# Security

Letting someone into your computer takes trust, so here is exactly how Ajna
Remote protects a connection.

## Found a problem?

Thank you for looking. Please report it privately with **Security → Report a
vulnerability** on the repository page, not in a public issue. Tell us what you
did, what happened and which version you used. Fixes go into the latest version.

We would welcome an independent review. None has been done yet.

## How a connection is protected

- Sessions use hybrid post-quantum key exchange (X25519MLKEM768), with no
  classical fallback. The server cannot read them.
- The TLS handshake itself is signed with ML-DSA-65, between the two computers
  and between the app and its server. The app offers and accepts no other
  certificate signature, and takes no notice of web certificate authorities.
- Each computer has an ML-DSA-65 identity on top of Ed25519. Both sides prove
  theirs over the TLS session itself before anything else happens: no password
  exchange, question or picture comes before it, and a missing or wrong proof
  ends the connection.
- What a computer registers, and what the server answers about a number, is
  signed with both Ed25519 and ML-DSA-65. The app pins the server's keys, for
  the connection and for each answer, so a forged web certificate is of no use
  against it.
- A computer's keys are remembered after the first connection. A number that
  leads elsewhere, or a known computer with a new ML-DSA key, is refused with a
  security warning. The computer being connected to does the same.
- **First connection:** a dishonest server could point you to the wrong
  computer, so something else has to say which one is right. Either:
  - you have their **computer code** (20 characters, shown under their number)
    or their full address, from them; or
  - somebody there accepts. They type the 6-digit code you read to them (not
    asked for computers they trust), then read you a second code from their
    screen, which you type. Nothing opens until it matches.

  This holds only if the codes come from them, over a call or in person, from
  someone you recognise.
- **With a password**, the number and the password are enough. The other
  computer must prove it holds the password before anything happens, and an
  impostor gets one guess per attempt. That proof is not post-quantum: typing
  the computer code too (or pasting an invite) removes the reliance on it on a
  first connection. A computer only found on the network needs its code.
- **Without asking:** you can let a trusted computer connect with no click, no
  password and no authenticator code. It is off until you switch it on for that
  computer, and only one whose 6-digit code was typed here can be trusted. What
  lets it in is its identity: it must prove both its ML-DSA-65 and its Ed25519
  key, as on every connection, and a computer with either key changed is
  refused or asked about. So whoever can use that computer, or copy its keys,
  can use this one. Take it back in Settings, under Trusted computers; removing
  or blocking the computer does too. Each visit is in the history.
- **Invite:** "Copy invite" gives the number and computer code in one line. Who
  pastes it has no code to read back.
- Both sides of a password sign-in prove they know the password without sending it (SPAKE2).
  SPAKE2 is not post-quantum, so it is not what says who is there: it runs only
  inside the session above, after both identity proofs, and is bound to them.
  Once the computer's keys are known, a quantum computer that breaks SPAKE2 still cannot see or change it from
  outside, and the computer being connected to reveals nothing to test a guess
  against until the right password has been proved to it. What remains: a
  computer you have verified but which is compromised can try to guess your
  password offline, and a weak or shared password protects little. If password
  access is off or paused you are asked whether to have a person there accept.
- A saved computer shows as online only to computers it has let in: trusted
  ones and ones accepted before, never to somebody who merely knows its number.
  Heartbeats and questions are signed with both keys, and answers with both of
  the server's. It can be switched off in Settings. The server sees which
  computers each one lists (as hashes of their keys) and who asks about whom.
- "Find nearby" is off until switched on. It tells the local network this
  computer's name and number, and grants nothing: connecting still needs
  approval or the password.
- A server address must be `https://`; `http://` is accepted only for this
  computer (and, in debug builds, the Android emulator's `10.0.2.2`).
- **On disk:** on macOS and Windows, keys, the two-factor secret, the password
  verifier and saved passwords are kept in the system keystore. If the keystore
  refuses, and on Linux and phones, they stay in the settings file. Programs
  running as you may still be able to get at them. The file is readable only by
  you (on Windows, by you and the system).
- Video is never sent through the server; without a direct path there is no
  session.

### Where classical cryptography is still used

- **The relay's login.** The server knows which computer is connecting to it by
  an Ed25519 signature. Forging one would let somebody receive or block what is
  relayed to that computer, not read it or pass for it to the other one.
- **The `EndpointId`** that a computer is dialled by is an Ed25519 key. Its
  certificate carries that key's signature over the ML-DSA one, and what is
  relied on to say who is there is the ML-DSA key.
- **Web certificates.** The app never uses one. A server can also be given a
  Let's Encrypt certificate for browsers and health checks, which is classical,
  as is the server's own connection to Let's Encrypt.
- **SPAKE2** (see above).
- **Signed requests for team reads** on the server are Ed25519 only. The app
  does not use teams.
- **Find nearby** has no cryptography at all, and is not believed.
- Keys at rest are as protected as the operating system's keystore or the file
  they are in.
