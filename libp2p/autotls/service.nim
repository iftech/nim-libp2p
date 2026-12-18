# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.push raises: [].}

import sequtils
import chronos, chronicles, net, uri
import chronos/apps/http/httpclient
import chronos/streams/tlsstream
from times import DateTime, now, toTime, toUnix, utc
import stew/byteutils

import
  ./acme/client,
  ./broker,
  ./storage,
  ./utils,
  ../crypto/rsa,
  ../crypto/rng,
  ../logging,
  ../nameresolving/nameresolver,
  ../nameresolving/dnsresolver,
  ../switch,
  ../local_peer_info,
  ../transports/transport,
  ../transports/tcptransport,
  ../transports/tls/certificate,
  ../utils/heartbeat,
  ../utils/ipaddr,
  ../utils/tlsredact,
  ../utils/future,
  ../wire

logScope:
  topics = "libp2p auto-tls"

export
  LetsEncryptDirectoryURL, AutoTLSError, DefaultDnsServers, DefaultRegistrationURL,
  AutotlsBroker, storage, tlsredact

const
  DefaultRenewCheckTime* = 1.hours
  DefaultRenewBufferTime* = 1.hours
  DefaultInitialCertTimeout* = 2.minutes
  DefaultInitialAddrTimeout* = 5.seconds
  DefaultIssueRetries = 3
  DefaultIssueRetryTime = 1.seconds

  DefaultDomainSuffix* = "libp2p.direct"

  AutotlsIssuanceNoErrorCause = "certificate issuance failed without an error"
  AutotlsStoredUrlWithoutKeyCause =
    "AutoTLS storage has an account URL without an account key"
  AutotlsStoredInvalidAccountKeyCause =
    "AutoTLS storage contains an invalid account key"
  AutotlsStoredIncompleteCertCause =
    "AutoTLS storage contains an incomplete certificate"
  AutotlsStoredInvalidExpiryCause =
    "AutoTLS storage contains a certificate with an invalid expiry"
  AutotlsStoredKeyMismatchCause =
    "AutoTLS storage contains a certificate and private key that do not match"
  AutotlsStoredInvalidCertCause =
    "AutoTLS storage contains an invalid certificate or private key"
  AutotlsSerializeAccountKeyCause = "Unable to serialize AutoTLS account key"
  AutotlsSerializeCertKeyCause = "Unable to serialize AutoTLS certificate key"
  AutotlsTlsPrivateKeyCause = "Unable to get TLS private key"
  AutotlsParseCertsCause = "Could not parse downloaded certificates"
  AutotlsDnsRecordsNotSetCause = "DNS records not set"
  AutotlsNoPeerInfoCause = "Cannot issue new certificate: localPeerInfo not set"
  AutotlsPublicIpCause = "Unable to determine public IP address"
  AutotlsNoDialableAddrCause =
    "No dialable TCP address available before the address discovery deadline"
  AutotlsCertKeyPairCause = "Unable to generate certificate key pair"

type AutotlsCert* = ref object
  cert*: TLSCertificate
  privkey*: TLSPrivateKey
  expiry*: DateTime

type CertSubscription* = ref object
  ## A subscription to certificates issued after it is created.
  updates: AsyncEventQueue[Opt[AutotlsCert]]
  key: EventQueueKey

type AutotlsConfig* = object
  acmeDirectoryURL*: Uri
  acmeHttpFlags*: HttpClientFlags
  nameResolver*: NameResolver
  ipAddress: Opt[IpAddress]
  renewCheckTime*: Duration
  renewBufferTime*: Duration
  initialCertTimeout*: Duration
    ## Total WSS startup budget, including waiting for the service to run,
    ## storage restoration, address discovery, ACME issuance and retries.
  initialAddrTimeout*: Duration
    ## TCP address discovery budget per issuance attempt, including address
    ## mappers. Allow room in initialCertTimeout for all issueRetries + 1
    ## attempts, retry delays and ACME issuance.
  issueRetries*: int
  issueRetryTime*: Duration
    ## Delay between issuance attempts. Also used for discovery polling, capped
    ## at one fifth of initialAddrTimeout so polling leaves room for retries.
  registrationURL*: Uri
  domainSuffix*: string
  dnsRetries*: int
  dnsRetryTime*: Duration
  acmeRetries*: int
  acmeRetryTime*: Duration
  finalizeRetries*: int
  finalizeRetryTime*: Duration
  storage*: AutotlsStorage

type AutotlsService* = ref object of Service
  acmeClient*: ACMEClient
  broker*: AutotlsBroker
  cert*: Opt[AutotlsCert]
  certFailure: Opt[LPResultError]
  certReady*: AsyncEvent
  certUpdates: AsyncEventQueue[Opt[AutotlsCert]]
  running*: AsyncEvent
  config*: AutotlsConfig
  managerFut: Future[void]
  localPeerInfo: LocalPeerInfo
  rng*: Rng
  publicIpWarnings: LogRateLimit
  storage*: AutotlsStorage

proc new*(
    T: typedesc[AutotlsCert],
    cert: TLSCertificate,
    privkey: TLSPrivateKey,
    expiry: DateTime,
): T =
  T(cert: cert, privkey: privkey, expiry: expiry)

method getCertWhenReady*(
    self: AutotlsService
): Future[LPResult[AutotlsCert]] {.base, async: (raises: [CancelledError]).} =
  self.cert.ifValue(cert):
    return ok(cert)
  await self.certReady.wait()
  self.cert.ifValue(cert):
    return ok(cert)
  let failure = self.certFailure.valueOr:
    return err(AutotlsIssuanceNoErrorCause)
  err(failure)

proc resetCertWait(self: AutotlsService) =
  self.certFailure = Opt.none(LPResultError)
  self.certReady.clear()

proc installCertificate(self: AutotlsService, cert: AutotlsCert) =
  ## Install a certificate and notify listeners that terminate TLS themselves.
  self.cert = Opt.some(cert)
  self.certFailure = Opt.none(LPResultError)
  self.certReady.fire()
  if not self.certUpdates.isNil:
    self.certUpdates.emit(Opt.some(cert))

proc waitUpdates*(
    self: CertSubscription
): Future[seq[AutotlsCert]] {.async: (raises: [CancelledError]).} =
  ## Wait for certificates issued since the previous call to this procedure.
  ## Returns an empty sequence when the service stops. The subscription remains
  ## active and will receive certificates issued after the service restarts.
  if self.updates.isNil: # The subscription was already unsubscribed
    return @[]

  try:
    (await self.updates.waitEvents(self.key)).filterIt(it.isSome()).mapIt(it.get())
  except AsyncEventQueueFullError:
    # Certificate update queues are always unbounded, so this is unreachable.
    return @[]

proc unsubscribe*(self: CertSubscription) =
  ## Stop receiving certificate updates. This procedure is idempotent.
  if not self.updates.isNil:
    self.updates.unregister(self.key)
    self.updates = nil

proc subscribeCertificateUpdates*(self: AutotlsService): CertSubscription =
  ## Subscribe to certificates issued after this call.
  if self.certUpdates.isNil:
    self.certUpdates = newAsyncEventQueue[Opt[AutotlsCert]]()
  CertSubscription(updates: self.certUpdates, key: self.certUpdates.register())

proc new*(
    T: typedesc[AutotlsConfig],
    ipAddress: Opt[IpAddress] = Opt.none(IpAddress),
    nameServers: seq[TransportAddress] = DefaultDnsServers,
    acmeDirectoryURL: Uri = LetsEncryptDirectoryURL,
    acmeHttpFlags: HttpClientFlags = {},
    renewCheckTime: Duration = DefaultRenewCheckTime,
    renewBufferTime: Duration = DefaultRenewBufferTime,
    initialCertTimeout: Duration = DefaultInitialCertTimeout,
    issueRetries: int = DefaultIssueRetries,
    issueRetryTime: Duration = DefaultIssueRetryTime,
    registrationURL: Uri = DefaultRegistrationURL,
    domainSuffix: string = DefaultDomainSuffix,
    dnsRetries: int = 10,
    dnsRetryTime: Duration = 1.seconds,
    acmeRetries: int = 10,
    acmeRetryTime: Duration = 1.seconds,
    finalizeRetries: int = 10,
    finalizeRetryTime: Duration = 1.seconds,
    storage: AutotlsStorage = nil,
    nameResolver: NameResolver = nil,
    initialAddrTimeout: Duration = DefaultInitialAddrTimeout,
): T =
  T(
    nameResolver:
      if nameResolver.isNil:
        DnsResolver.new(nameServers)
      else:
        nameResolver,
    acmeDirectoryURL: acmeDirectoryURL,
    acmeHttpFlags: acmeHttpFlags,
    ipAddress: ipAddress,
    renewCheckTime: renewCheckTime,
    renewBufferTime: renewBufferTime,
    initialCertTimeout: initialCertTimeout,
    initialAddrTimeout: initialAddrTimeout,
    issueRetries: issueRetries,
    issueRetryTime: issueRetryTime,
    registrationURL: registrationURL,
    domainSuffix: domainSuffix,
    dnsRetries: dnsRetries,
    dnsRetryTime: dnsRetryTime,
    acmeRetries: acmeRetries,
    acmeRetryTime: acmeRetryTime,
    finalizeRetries: finalizeRetries,
    finalizeRetryTime: finalizeRetryTime,
    storage: storage,
  )

proc new*(
    T: typedesc[AutotlsService], rng: Rng, config: AutotlsConfig = AutotlsConfig.new()
): T =
  T(
    rng: rng,
    config: config,
    broker: AutotlsBroker.new(rng, config.registrationURL),
    cert: Opt.none(AutotlsCert),
    certFailure: Opt.none(LPResultError),
    certReady: newAsyncEvent(),
    certUpdates: newAsyncEventQueue[Opt[AutotlsCert]](),
    running: newAsyncEvent(),
    storage:
      if config.storage.isNil:
        AutotlsStorage(AutotlsMemoryStorage.new())
      else:
        config.storage,
  )

proc isRunning*(self: AutotlsService): bool =
  self.running.isSet()

proc newStorageKey(self: AutotlsService): LPResult[AutotlsStorageKey] =
  ok(
    AutotlsStorageKey(
      peerLabel: ?encodePeerId(self.localPeerInfo.peerId),
      acmeDirectoryURL: self.config.acmeDirectoryURL,
      domainSuffix: self.config.domainSuffix,
    )
  )

type ValidatedAutotlsState = object
  ## Parsed state suitable for restoring an AutoTLS service.
  accountKey*: Opt[RsaPrivateKey]
  accountKid*: Kid
  certificate*: Opt[AutotlsCert]
  certificateExpired*: bool

proc validate(state: AutotlsStoredState): LPResult[ValidatedAutotlsState] =
  var validated = ValidatedAutotlsState(
    accountKey: Opt.none(RsaPrivateKey), certificate: Opt.none(AutotlsCert)
  )
  if state.accountKey.len == 0 and state.accountKid.len > 0:
    return err(AutotlsStoredUrlWithoutKeyCause)
  if state.accountKey.len > 0:
    let key = RsaPrivateKey.init(state.accountKey).valueOr:
      return err(AutotlsStoredInvalidAccountKeyCause)
    validated.accountKey = Opt.some(key)
    validated.accountKid = state.accountKid

  let hasCertificate = state.certificatePem.len > 0
  let hasCertificateKey = state.certificateKeyPem.len > 0
  if hasCertificate xor hasCertificateKey:
    return err(AutotlsStoredIncompleteCertCause)
  if hasCertificate:
    let expiry = validTo(state.certificatePem.toBytes, PEM).valueOr:
      return err(AutotlsStoredInvalidExpiryCause)
    if expiry.toUnix > now().toTime.toUnix:
      try:
        let certificate = TLSCertificate.init(state.certificatePem)
        let privateKey = TLSPrivateKey.init(state.certificateKeyPem)
        if not matchesPrivateKey(
          state.certificatePem.toBytes, state.certificateKeyPem.toBytes
        ):
          return err(AutotlsStoredKeyMismatchCause)
        validated.certificate =
          Opt.some(AutotlsCert.new(certificate, privateKey, expiry.utc))
      except TLSStreamProtocolError as e:
        return err(e, AutotlsStoredInvalidCertCause)
    else:
      validated.certificateExpired = true
  ok(validated)

proc restoreState(
    self: AutotlsService
): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
  ## Restore state before creating the ACME client so its account identity is
  ## retained across process restarts.
  let storageKey = ?self.newStorageKey()
  var validated = ValidatedAutotlsState()

  let state = ?(await self.storage.load(storageKey))
  state.ifValue(storedState):
    validated = ?storedState.validate()
    validated.certificate.ifValue(certificate):
      self.installCertificate(certificate)
      info "Restored AutoTLS certificate from storage"
    if validated.certificateExpired:
      info "Stored AutoTLS certificate is expired; a replacement will be requested"

  # Keeping this conditional makes tests and advanced callers that inject a
  # custom ACME API continue to work, while normal construction happens only
  # after persistence has been read.
  if self.acmeClient.isNil:
    self.acmeClient = ACMEClient.new(
      api = ACMEApi.new(self.config.acmeDirectoryURL, self.config.acmeHttpFlags),
      rng = self.rng,
      key = validated.accountKey,
      kid = validated.accountKid,
    )
  ok()

proc saveAccount(
    self: AutotlsService
): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
  ## Update the identity without replacing any previously stored certificate.
  let storageKey = ?self.newStorageKey()
  let accountKey = self.acmeClient.key.getBytes().valueOr:
    return err(AutotlsSerializeAccountKeyCause)
  let existing = ?(await self.storage.load(storageKey))
  var state = existing.valueOr(AutotlsStoredState())
  state.accountKey = accountKey
  state.accountKid = self.acmeClient.kid
  await self.storage.save(storageKey, state)

proc saveState(
    self: AutotlsService,
    certificate: ACMECertificateResponse,
    certKeyPair: RsaPrivateKey,
): Future[LPResult[void]] {.async: (raises: [CancelledError]).} =
  ## Save state only after ACME completed issuance. A save failure does not
  ## invalidate the usable in-memory certificate, but is reported to callers.
  let storageKey = ?self.newStorageKey()
  let accountKey = self.acmeClient.key.getBytes().valueOr:
    return err(AutotlsSerializeAccountKeyCause)
  let certificateKey = certKeyPair.getBytes().valueOr:
    return err(AutotlsSerializeCertKeyCause)
  let state = AutotlsStoredState(
    accountKey: accountKey,
    accountKid: self.acmeClient.kid,
    certificatePem: certificate.rawCertificate,
    certificateKeyPem: certificateKey.pemEncode("PRIVATE KEY"),
  )
  await self.storage.save(storageKey, state)

proc newAutotlsCert(
    certificate: ACMECertificateResponse, certKeyPair: RsaPrivateKey
): Result[AutotlsCert, LPResultError] =
  let derPrivKey = certKeyPair.getBytes().valueOr:
    return err(error, AutotlsTlsPrivateKeyCause)

  try:
    ok(
      AutotlsCert.new(
        TLSCertificate.init(certificate.rawCertificate),
        TLSPrivateKey.init(derPrivKey.pemEncode("PRIVATE KEY")),
        certificate.certificateExpiry,
      )
    )
  except TLSStreamProtocolError as e:
    err(e, AutotlsParseCertsCause)

proc publishChallenge(
    self: AutotlsService,
    baseDomain: api.Domain,
    keyAuth: KeyAuthorization,
    addrs: seq[MultiAddress],
): Future[Result[void, LPResultError]] {.async: (raises: [CancelledError]).} =
  # broker encapsulates request construction, bearer handling and response
  # validation: it either registers the challenge or raises on failure
  let dnsSet =
    try:
      await self.broker.sendChallenge(self.localPeerInfo, addrs, keyAuth)
      await checkDNSRecords(
        self.config.nameResolver,
        self.config.ipAddress.get(),
        baseDomain,
        keyAuth,
        self.config.dnsRetries,
        self.config.dnsRetryTime,
      )
    except LPError as e:
      return err(e, $e.name)
  if not dnsSet:
    return err(AutotlsDnsRecordsNotSetCause)
  ok()

proc requestCertificate(
    self: AutotlsService,
    baseDomain: api.Domain,
    certKeyPair: RsaPrivateKey,
    addrs: seq[MultiAddress],
): Future[Result[ACMECertificateResponse, LPResultError]] {.
    async: (raises: [CancelledError])
.} =
  # Save the key before registration so a restart can reuse it even if
  # registration succeeds but its response is lost.
  ?(await self.saveAccount())
  let needsRegistration = self.acmeClient.kid.len == 0
  discard ?(await self.acmeClient.getOrInitKid())
  if needsRegistration:
    # Save the account URL before ordering, so a restart can restore it.
    ?(await self.saveAccount())
  trace "Requesting ACME challenge"
  let challengeResult =
    await self.acmeClient.getChallenge(@[api.Domain("*." & baseDomain)])
  if challengeResult.isOfError(ACMEAccountDoesNotExist):
    # Forget the stale URL in storage as well as memory; the next attempt
    # can register or look up the account using the same key.
    self.acmeClient.kid = Kid("")
    ?(await self.saveAccount())
  let dns01Challenge = ?challengeResult
  trace "Generating key authorization"
  let keyAuth = self.acmeClient.genKeyAuthorization(dns01Challenge.dns01.token)

  ?(await self.publishChallenge(baseDomain, keyAuth, addrs))

  trace "Notifying challenge completion to ACME and downloading cert"
  let certificateResult = await self.acmeClient.getCertificate(
    api.Domain("*." & baseDomain),
    certKeyPair,
    dns01Challenge,
    self.config.acmeRetries,
    self.config.finalizeRetries,
  )
  if certificateResult.isOfError(ACMEAccountDoesNotExist):
    # The account can also disappear after the challenge was obtained.
    self.acmeClient.kid = Kid("")
    ?(await self.saveAccount())
  certificateResult

proc boundAddrs(switch: Switch): seq[MultiAddress] =
  var boundAddrs: seq[MultiAddress]
  for transport in switch.transports:
    if transport.running:
      boundAddrs &= transport.addrs
  return boundAddrs

proc checkIssuanceShutdown(switch: Switch) {.raises: [CancelledError].} =
  if switch.isStopping() or switch.addressManager.shuttingDown:
    raise newException(CancelledError, "AutoTLS certificate issuance stopped")

proc brokerAddrs(
    self: AutotlsService, switch: Switch
): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
  ## Wait for a TCP listener to bind, then use its concrete addresses instead
  ## of the final manager bound addresses, which are populated only after every
  ## transport has started.
  switch.checkIssuanceShutdown()
  let tcpTransports = switch.transports.filterIt(it of TcpTransport)
  if tcpTransports.len == 0:
    return @[]

  let pollInterval =
    min(self.config.issueRetryTime, self.config.initialAddrTimeout div 5)

  proc discoverAddrs(): Future[seq[MultiAddress]] {.async: (raises: [CancelledError]).} =
    proc isTcpAddress(address: MultiAddress): bool =
      for transport in tcpTransports:
        if transport.handles(address):
          return true
      false

    while true:
      switch.checkIssuanceShutdown()
      var started: seq[Transport]
      for transport in tcpTransports:
        if transport.running:
          started.add(transport)

      if started.len > 0:
        # Address mappers maintain state for the complete set of bound
        # addresses. In particular, passing only one TCP transport would make
        # them withdraw mappings and candidates belonging to other transports.
        let boundAddrs = switch.boundAddrs()
        if boundAddrs.len > 0:
          switch.addressManager.setBoundAddrs(boundAddrs)
          let resolution = await switch.addressManager.resolve()
          switch.checkIssuanceShutdown()
          if resolution.stale:
            # Inputs changed mid-resolution (e.g. Switch's background refresh
            # committed a newer revision). Back off so the competing resolver
            # can finish instead of immediately re-acquiring the lock.
            await sleepAsync(pollInterval)
            continue
          let addrs = resolution.addrs
          # Explicit announcements are an operator-selected broker payload and
          # historically were forwarded as a whole, even when they include a
          # non-TCP address.
          if switch.addressManager.announcedAddrs.len > 0 and addrs.len > 0:
            return addrs
          let tcpAddrs = addrs.filterIt(isTcpAddress(it))
          if tcpAddrs.len > 0:
            return tcpAddrs

      let pending = tcpTransports.filterIt(not it.running)
      if pending.len > 0:
        let notStarted = pending.filterIt(not it.onRunning.isSet)
        if notStarted.len > 0:
          let waits = notStarted.mapIt(it.onRunning.wait())
          try:
            discard await race(waits)
          except ValueError:
            # The list cannot normally be empty after the check above; retain the
            # guard because a future combinator rejects an empty sequence.
            discard
          finally:
            waits.cancelSoon()
        else:
          # AsyncEvent is sticky: a stopped transport's onRunning event remains
          # set from an earlier start, so awaiting it would spin immediately.
          await sleepAsync(pollInterval)
      else:
        # Every TCP transport has started. If none bound a listener, they are all
        # dial-only (or their listen addresses were filtered before startup), so
        # no future address discovery can make this issuance attempt viable.
        if tcpTransports.allIt(it.addrs.len == 0):
          return @[]

        # At least one transport has a bound address, but its mapper may still
        # be becoming ready. Keep retrying until the discovery deadline.
        await sleepAsync(pollInterval)

  let discoverAddrsFut = discoverAddrs()
  try:
    return await discoverAddrsFut.wait(self.config.initialAddrTimeout)
  except AsyncTimeoutError:
    switch.checkIssuanceShutdown()
    warn "TCP address discovery timed out",
      timeout = self.config.initialAddrTimeout,
      hint =
        "Check TCP listener and address mapper readiness; increase AutotlsConfig.initialAddrTimeout if discovery needs more time, leaving room in initialCertTimeout for retries and ACME issuance"
    return @[]
  finally:
    discoverAddrsFut.cancelSoon()

proc issueCertificate(
    self: AutotlsService, switch: Switch
): Future[Result[void, LPResultError]] {.async: (raises: [CancelledError]).} =
  trace "Issuing certificate"
  switch.checkIssuanceShutdown()

  if self.localPeerInfo.isNil():
    return err(AutotlsNoPeerInfoCause)

  if self.config.ipAddress.isNone():
    let ip = getPublicIPAddress().valueOr:
      let ipLookupError = error
      if self.publicIpWarnings.allowLog():
        warn "Certificate issuance failed: unable to determine public IP address",
          err = ipLookupError,
          hint =
            "Set AutotlsConfig.ipAddress or ensure the node is reachable from the public internet"
      return err(ipLookupError, AutotlsPublicIpCause)
    self.config.ipAddress = Opt.some(ip)

  let addrs = await self.brokerAddrs(switch)
  switch.checkIssuanceShutdown()
  if addrs.len == 0:
    return err(AutotlsNoDialableAddrCause)

  let peerLabel = ?encodePeerId(self.localPeerInfo.peerId)
  let baseDomain = api.Domain(peerLabel & "." & self.config.domainSuffix)

  let certKeyPair = RsaPrivateKey.random(self.rng).valueOr:
    return err(error, AutotlsCertKeyPairCause)

  let certificate = ?(await self.requestCertificate(baseDomain, certKeyPair, addrs))

  trace "Installing certificate"
  self.installCertificate(?newAutotlsCert(certificate, certKeyPair))
  let saved = await self.saveState(certificate, certKeyPair)
  if saved.isErr:
    # The certificate remains valid in this process. Returning success avoids
    # immediately ordering another one solely because persistence failed.
    error "Issued AutoTLS certificate could not be persisted", err = saved.error
  info "AutoTLS successfully renewed certificate"
  ok()

proc hasTcpTransport(switch: Switch): bool =
  switch.transports.anyIt(it of TcpTransport)

proc tryIssueCertificate(
    self: AutotlsService, switch: Switch
) {.async: (raises: [CancelledError]).} =
  if self.cert.isNone():
    self.resetCertWait()

  var lastError: LPResultError
  let operation = if self.cert.isSome(): "renewal" else: "initial issuance"
  var attempts = 0
  var outcome = "cancelled"
  defer:
    debug "Certificate issuance finished",
      operation, outcome, attempts, hasCertificate = self.cert.isSome()

  for attempt in 0 .. self.config.issueRetries:
    if attempt > 0:
      await sleepAsync(self.config.issueRetryTime)
    switch.checkIssuanceShutdown()
    attempts.inc()
    let issued = await self.issueCertificate(switch)
    if issued.isOk():
      outcome = "issued"
      return
    switch.checkIssuanceShutdown()

    outcome = "failed"
    lastError = issued.error
    trace "Certificate issuance failed", err = lastError, attempt = attempt + 1

  switch.checkIssuanceShutdown()
  error "Failed to issue certificate",
    err = lastError,
    operation,
    maxAttempts = self.config.issueRetries + 1,
    hasCertificate = self.cert.isSome(),
    expiry = (if self.cert.isSome: $self.cert.get().expiry else: "none")

  if self.cert.isNone():
    self.certFailure = Opt.some(lastError)
    self.certReady.fire()

proc needsRenewal(expiry: DateTime, renewBufferTime: Duration): bool =
  ## Compare absolute times to avoid overflowing Chronos's nanosecond Duration
  ## for certificates that expire far in the future.
  expiry.toTime.toUnix <= now().toTime.toUnix + renewBufferTime.seconds

const MissingTcpTransportCause* = "Could not find a TcpTransport in switch"

method start*(
    self: AutotlsService, switch: Switch
) {.async: (raises: [CancelledError, LPError]).} =
  self.running.fire()
  self.localPeerInfo = switch.localPeerInfo

  let restored = await self.restoreState()
  if restored.isErr:
    let failure = "Could not restore AutoTLS state: " & $restored.error
    error "Could not restore AutoTLS state", err = restored.error
    self.certFailure = Opt.some(LPResultError.init(failure))
    self.certReady.fire()
    raise newException(LPError, failure)

  # The switch starts services concurrently with transports. Requiring the TCP
  # transport to be running here could fail when the service starts first, so
  # AutotlsService should only check whether a transport exists.
  if not switch.hasTcpTransport():
    error MissingTcpTransportCause
    self.certFailure = Opt.some(LPResultError.init(MissingTcpTransportCause))
    self.certReady.fire()
    return

  if self.cert.isNone():
    self.resetCertWait()

  proc manageCert() {.async: (raises: []).} =
    try:
      heartbeat "Certificate Management", self.config.renewCheckTime:
        if self.cert.isNone():
          await self.tryIssueCertificate(switch)

        self.cert.ifValue(cert):
          if needsRenewal(cert.expiry, self.config.renewBufferTime):
            await self.tryIssueCertificate(switch)
    except CancelledError:
      trace "Autotls management cancelled"

  self.managerFut = manageCert()
  info "AutoTLS management started"

method stop*(
    self: AutotlsService, switch: Switch
) {.async: (raises: [CancelledError]).} =
  self.running.clear()
  if not self.certUpdates.isNil():
    self.certUpdates.emit(Opt.none(AutotlsCert))
  if not self.managerFut.isNil():
    await self.managerFut.cancelAndWait()
    self.managerFut = nil
  if not self.acmeClient.isNil():
    await self.acmeClient.close()
    self.acmeClient = nil
  if not self.broker.isNil():
    await self.broker.close()

when defined(libp2p_testing):
  export installCertificate, issueCertificate, ValidatedAutotlsState, validate
