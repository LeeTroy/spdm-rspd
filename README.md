# spdm-rspd

SPDM responder daemon for the AST2700's CA35 Linux. It listens for SPDM over MCTP
(message types 5 and 6), and over TCP if asked to, and answers in one of two modes,
which can be changed while it runs.

```
                              +-- bridge ------> mctpmbox0 (MCTP over IPC) --> aspeed-irot (SSP)
requester --MCTP--> spdm-rspd |
                              +-- standalone --> libspdm 4.0.0 --> bootmcu IPC --> Caliptra
```

| | bridge | standalone |
|---|---|---|
| SPDM protocol handled by | aspeed-irot | this daemon, with libspdm 4.0.0 |
| Session keys held by | aspeed-irot | Linux |
| Needs | aspeed-irot running, `mctpmbox0` up | `/dev/431880000.mbox-bootmcu-1` |

Both modes offer SPDM 1.2 to 1.4 with ECDSA P-384 or ML-DSA-87, the same
certificate chains, and Caliptra's PCR quote as measurement manifest (index 0xFD).

**Both modes present the same device identity**, because both use Caliptra's default
DPE context. A verifier cannot tell from the evidence whether aspeed-irot or Linux
answered. Use standalone mode only where Linux is trusted to speak for the device.

## Build

```sh
git submodule update --init libspdm
git -C libspdm submodule update --init os_stub/openssllib/openssl
meson setup build-aarch64 --cross-file cross/aarch64-linux-gnu.ini
meson compile -C build-aarch64
```

This needs Meson 1.1 or later, and CMake, make and perl, as libspdm and its OpenSSL
are built by their own build systems (`scripts/build-libspdm.sh`). The first build
takes a few minutes; `-Dlibspdm_jobs=N` sets the number of parallel jobs (default 4).
After updating the libspdm submodule, use a new build directory.

The result, `build-aarch64/spdm-rspd`, is statically linked; `-Dstatic=false` links
the C library dynamically. The linker's warnings about `dlopen` and `getaddrinfo` are
harmless.

## Use

```sh
spdm-rspd --mode bridge --eid 11          # run
spdm-rspd ctl status                      # show the mode
spdm-rspd ctl standalone                  # switch the running daemon
spdm-rspd ctl bridge
```

`--eid` is the local EID to serve. It is required when another program listens for
SPDM on any EID, as OpenBMC's `spdmd` does. See `spdm-rspd --help` for the rest.

`systemd/spdm-rspd.service` runs it at boot; set `SPDM_RSPD_ARGS` in
`/etc/default/spdm-rspd`. A mode chosen with `ctl` lasts until the daemon restarts.

Switching ends the requester's SPDM connection: it has to start again with
GET_VERSION. If the new mode cannot start, the old one keeps running.

## SPDM over TCP

`--tcp ADDR[:PORT]` also serves SPDM over TCP as defined by DMTF DSP0287 1.0. The
default port is 4194. The requester connects to the daemon; the daemon never connects
out.

```sh
spdm-rspd --mode standalone --eid 11 --tcp 0.0.0.0     # any IPv4 address
spdm-rspd --mode standalone --eid 11 --tcp [::]        # any IPv6 or IPv4 address
spdm-rspd --mode bridge --eid 11 --tcp 192.0.2.1:4194  # one address
```

| | bridge | standalone |
|---|---|---|
| Certificates, challenge, signed measurements | yes | yes |
| Secure sessions | no: KEY_EXCHANGE gets UnsupportedRequest | yes |
| SPDM connection | shared with the MCTP requesters | separate from MCTP |

Bridge mode has no sessions because MCTP and TCP frame secured messages differently
inside the encrypted part, and only aspeed-irot has the keys.

**The port is open to anyone who can reach it.** There is no access control, and
DSP0287 forbids TLS. A client cannot read secrets, but it can ask for signatures,
which keep Caliptra busy and delay aspeed-irot. So listen on a management network
only. The daemon limits the effect:

- One client at a time; others are disconnected at once.
- A client is disconnected after 30 s of silence (490 s in a secure session), or if a
  message is incomplete for 10 s.
- A client that has kept the daemon busy for 10 s has to wait between requests, so that
  it uses at most half of the time. An ordinary attestation stays below that.

An SPDM connection ends with its TCP connection. Switching the mode disconnects the
client.

## Limits

- One SPDM connection at a time in either mode, like aspeed-irot; standalone mode has
  one more for TCP. A second requester's GET_VERSION ends the first one's connection
  and sessions.
- Caliptra is shared with aspeed-irot, so signatures can queue behind each other.
  Standalone mode advertises CTExponent 23 (8.4 s) for that reason.
- The daemon does not register with `mctpd`, so an MCTP Get Message Type Support
  request does not list SPDM because of it.
- Standalone mode does not provision certificates. It uses the IDevID and PQ.DevID
  certificates that the firmware loaded into Caliptra at boot, and offers ECDSA only
  if there is no PQ.DevID certificate.
- The ML-DSA root CA in `src/certs` is a development CA. The files there are copies
  of aspeed-irot's and must be kept in step.
