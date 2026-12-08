# rusp

Send files, folders and text between computers and phones, end-to-end encrypted.
A [croc](https://github.com/schollz/croc)-style tool written entirely in Rust, with:

- **`rusp` CLI**: `rusp send` / `rusp <code>` / `rusp relay` (Windows, Linux, macOS)
- **Terminal UI**: run `rusp` with no arguments, with a file browser, live progress and accept/decline prompts
- **Desktop and Android app**: Tauri 2 with a Leptos (Rust → WASM) UI

```text
$ rusp send report.pdf photos/
Sending 214 files (700.0 MiB)
Code: 482 913
On the other device: rusp 482913
```

## Features

- **Nearby devices, no code needed.** Open Send and the phones and computers on your network that have Rusp open are listed; tap one and its owner is asked to accept. The first time two devices meet, both screens show the same six-digit check number. Tick Remember on both and next time each shows a ✓ and no number; until both have, both keep showing the number. Settings has who can send to you: everyone (asking every time), only devices you remembered, or no one. From a terminal: `rusp nearby`, `rusp send --to NAME` and `rusp listen`.
- **Nearby over Bluetooth, no shared network needed.** Windows PCs and Android phones with Rusp open also find each other over Bluetooth LE, so a phone off Wi-Fi still lists the PC. Tapping a device heard over Bluetooth brings up a direct Wi-Fi link for the transfer. A PC whose Bluetooth can't advertise (some MediaTek adapters) connects to the phones it hears and tells them it is there instead; the app, the terminal UI and the CLI say when only phones running Rusp can find it.
- **Scan to send.** A receiver can show its own QR code (Settings: Show a QR code on Receive; `rusp receive --qr`, or always with `rusp config --receive-qr on`; Ctrl+R in the terminal UI). A phone picks files, taps Scan to send and points its camera at the screen, which is easier than holding a phone up to a PC's webcam. The QR code names the receiver by its key, so the phone refuses any other device before saying anything about the files, and the receiver still accepts as for a tap in Nearby. With no shared Wi-Fi, the receiver can bring up a network for the phone (Bring up a network; `--offer-network`), or the phone reaches it over Bluetooth.
- **Six-digit codes** like `482 913`, quick to read out and type on a phone. Spaces or dashes, either way. For more strength, `rusp send --words 3` makes a word code like `4821-orbit-velvet-candle` (4 digits + 3 of the 2048 BIP-39 words); `rusp config --code words` makes that the default, as does the Codes setting in the app and the terminal UI.
- **End-to-end encryption.** The code feeds a SPAKE2 key exchange, so a wrong guess fails immediately and gives an attacker exactly one online try: a 1-in-10,000 chance with a six-digit code. A code allows one try. After a wrong one it stops working on both sides ("Someone entered a wrong code, so this code stopped working"), and the sender sends again for a new code. Every frame is sealed with ChaCha20-Poly1305 using per-direction keys.
- **Codes are checked before they are shown.** The sender first takes its place on the relay and asks the local network whether anyone else is using the code's room, and only shows a code that is free. On the receiving side, the app starts on Enter rather than at the sixth digit, so a typo doesn't use up the sender's code.
- **Direct Wi-Fi links.** A transfer of 32 MiB or more between a Windows PC and an Android phone, or between two Android phones, moves onto a direct Wi-Fi link once it is under way, typically 40–70 MB/s on 5 GHz. The PC hosts the link and the phone pairs in, so both stay on their own networks. When that would be slow (a PC on 2.4 GHz Wi-Fi) or doesn't work, the PC can join the phone's 5 GHz link instead, but only with at least 250 MB to go and after its user agrees, since its internet pauses meanwhile. A PC that is wired, with its Wi-Fi on but not connected, joins without asking. The transfer carries on from where it was, falls back to the original connection if the link drops, and everything is put back afterwards. While it runs, the app, the terminal UI and the CLI show the route: local network, setting up, or direct link with its band and speed. On by default; turn it off with the Direct connection setting or `rusp config --direct off`.
- **Local network first.** The receiver broadcasts on the LAN and connects directly when the sender is nearby. Otherwise both meet at a relay, which only ever sees ciphertext.
- **Folders, multiple files and text messages.** Empty directories are preserved.
- **Resume.** Interrupted downloads stay as `name.rusp-part`. The next transfer of the same file continues where it stopped, after verifying the partial data matches (BLAKE3).
- **Integrity.** Each file is hashed with BLAKE3 on both ends.
- **Safe receiving.** Paths are sanitised: no `..`, absolute paths or Windows reserved names. Existing files are never overwritten; new ones are saved as `name (1).ext` unless you pass `--overwrite`.
- **Self-hostable relay** with an optional password and limits per address.
- **QR codes.** The sender also shows the code as a QR code (in the app, the terminal UI, and with `rusp send --qr`); the Android app scans it with the camera. When the devices share no network, the sender's QR code also carries a direct Wi-Fi network the phone joins first.
- **Share to Rusp on Android.** Rusp appears in the share sheet: shared files land in the Send list, shared text and links in the message.

## Download

Each release on the [Releases page](https://github.com/TringyTrongy/rusp/releases) has:

- the `rusp` CLI for Linux (static, x86_64 and arm64), Windows and macOS (Apple silicon and Intel)
- the desktop app: `.msi` and `-setup.exe` for Windows, `.deb`, `.rpm` and `.AppImage` for Linux, a universal `.dmg` for macOS
- the Android app as an arm64 `.apk`
- the relay as a container image, `ghcr.io/tringytrongy/rusp-relay`

Releases are built by [.github/workflows/release.yml](.github/workflows/release.yml) when a version tag (`v0.2.0`) is pushed.

## Install / build

You need [Rust](https://rustup.rs) 1.90 or newer.

```bash
cargo build --release          # builds target/release/rusp (CLI + TUI + relay)
cargo test                     # unit + end-to-end tests
```

### Desktop app (Windows, Linux, macOS)

```bash
cargo install tauri-cli --version "^2" --locked
cargo install trunk --locked
rustup target add wasm32-unknown-unknown
cd app
cargo tauri dev                # run with hot reload
cargo tauri build              # installers in target/release/bundle/
```

On Linux, install the WebKitGTK build dependencies first. On Debian/Ubuntu:
`sudo apt install libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev`.

### Android app

You need the Android SDK and NDK (Android Studio installs both), plus JDK 17 or newer.

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
export ANDROID_HOME=$HOME/Android/Sdk
export NDK_HOME=$ANDROID_HOME/ndk/<version>
cd app
cargo tauri android dev                          # run on a connected device or emulator
cargo tauri android build --apk --target aarch64 # release APK for arm64 phones
```

On Windows, `cargo tauri android build` needs **Developer Mode** (Settings → System → For developers), because it symlinks the native library into the Gradle project.
Without Developer Mode, run `.\scripts\android-apk.ps1 -DebugSign`. It copies the library instead and leaves a test-signed APK in `dist/`. With the release key in `~/.android/rusp-release.jks`, `-ReleaseSign` signs it like the published APK, so it installs over a release.

A release APK must be signed before it installs. For testing you can sign it with the debug key:

```bash
apksigner sign --ks ~/.android/debug.keystore --ks-pass pass:android \
  --out rusp.apk app/src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk
```

For distribution, create your own keystore and configure it in `app/src-tauri/gen/android/app/build.gradle.kts`.
See [Tauri's signing guide](https://v2.tauri.app/distribute/sign/android/).

## Usage

```bash
rusp send file.zip folder/            # send files and folders
rusp send --text "the wifi password"  # send text (use "-" to read stdin)
rusp send --code 1234-my-own-phrase x # choose the code yourself
rusp send --words 3 secret.pdf        # a longer, stronger word code
rusp send --qr photo.jpg              # also show the code as a QR code
rusp 482 913                          # receive (same as `rusp receive …`)
rusp config --code words:4            # make 4-word codes the default
rusp receive -o ~/inbox -y            # choose the folder, skip the prompt
rusp nearby                           # list the devices nearby with Rusp open
rusp send --to "TringyTrongy's Phone" a.pdf  # send to one of them, without a code
rusp listen                           # be visible nearby, take one transfer
rusp devices                          # remembered devices (also forget, block, unblock)
rusp config --name "Den PC" --nearby known   # your name, and who may send
rusp                                   # interactive terminal UI
```

A device nearby is found by name, by the start of its name, or by the start of a remembered device's fingerprint (`rusp devices` lists them); a name that fits more than one is an error. `rusp listen -y` accepts from remembered devices without asking, and still asks about the rest.

Received text goes to stdout, so `rusp <code> > note.txt` works. Ctrl+C during a receive keeps the partial files, so you can resume later.
Codes in a command line are visible to other users of the same machine. On shared machines, run `rusp receive` without a code to be prompted, or set `RUSP_CODE`.

### Relays

Without a relay, both devices must be on the same local network. To transfer across the internet, run a relay anywhere both sides can reach, such as a small VPS:

```bash
rusp relay                                 # listens on 0.0.0.0:9009
rusp relay --listen [::]:9009 --password s3cret
```

Give a relay that others can reach a password. Six-digit codes share 100 rooms, so on an open relay a stranger could hold rooms to get in the way of transfers. Senders notice this and draw a new code, and after a few such codes they suggest a password or word codes. The relay also limits each address to 8 connections waiting at once and 30 joins a minute, answering beyond that as if the room were taken; `--max-waiting-per-ip N` and `--joins-per-minute N` change the limits (0 turns one off).

Then point clients at it, once:

```bash
rusp config --relay relay.example.com:9009 --relay-pass s3cret
```

Or use `--relay` and `--relay-pass` per command, or the `RUSP_RELAY` and `RUSP_RELAY_PASS` environment variables. In the app, set it under **Settings**.
To ship binaries that already know your relay, build with `RUSP_DEFAULT_RELAY=relay.example.com:9009 cargo build --release`.

The relay also comes as a small container image (a static binary, nothing else):

```bash
docker run -d --restart unless-stopped -p 9009:9009 -e RUSP_RELAY_PASS=s3cret ghcr.io/tringytrongy/rusp-relay
docker build -t rusp-relay .               # or build it from this repository
```

A minimal systemd unit for the relay:

```ini
[Unit]
Description=rusp relay
After=network-online.target

[Service]
ExecStart=/usr/local/bin/rusp relay --listen 0.0.0.0:9009
Environment=RUSP_RELAY_PASS=s3cret
DynamicUser=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Open TCP 9009 on the relay host. For LAN discovery, UDP 9009 must be reachable between devices on the local network. Nearby devices use UDP 9010 and a TCP port picked at start; on Windows, allow Rusp through the firewall when it asks, and keep the network set to Private, since Windows closes Public networks to devices nearby (the app says so when that is the case). The CLI, the TUI and the desktop app share one config file, and with it this computer's key and remembered devices: `rusp config` prints its path.

## How it works

```text
sender                         relay / LAN                        receiver
  │ room = SHA-256(first two digits)                                 │
  ├──────────── join(room, sender) ──▶│◀── join(room, receiver) ─────┤  (or direct LAN connection)
  │◀═══════════════════════ SPAKE2(full code) ══════════════════════▶│
  │◀══════════════════ HMAC key confirmation ═══════════════════════▶│  wrong code → stops here
  ├── Offer{files, text} ──────────────────────────────────────────▶ │
  │◀─────────────────────────────────── Accept{resume points} ───────┤  user confirms
  ├── FileStart, data…, FileEnd{blake3} (per file) ────────────────▶ │
  ├── Done ────────────────────────────────────────────────────────▶ │
  │◀──────────────────────────────────────────────────── Finished ───┤
```

- Only the hashed room (the first two digits, `48`) is ever visible to the relay or the LAN. The rest of the code never leaves either device; it is only used in SPAKE2. (A word code's room is its first two segments, such as `4821-orbit`.)
- Reserve, then show. The sender holds the room on the relay and asks the LAN whether another sender is answering for it, for at most 1.5 seconds, and draws another code if the room is taken. Nobody can know a code before it is shown, so a peer that pairs with the sender before then is dropped without starting SPAKE2, and a new code is drawn. If the relay only reports the room as taken after the code was shown, the sender shows a new code and says so.
- After SPAKE2, HKDF-SHA256 derives a key for each direction and a confirmation key. Frames are `u32 length ‖ ChaCha20-Poly1305(kind ‖ payload)`, with the frame counter as the nonce.
- The relay pairs one sender with one receiver per room, sends keepalives while they wait, then just copies bytes.
- LAN discovery: the receiver broadcasts `RUSPQRY1 ‖ room` on UDP 9009. The sender replies with its TCP port and a random id, and the receiver connects directly. If two senders nearby answer for the same room, the receiver connects to neither ("Two devices nearby are using codes that start with 48") rather than spend someone's code, and asks for a new one.
- Nearby devices: a visible device answers `RUSPNB1?` probes on UDP 9010, sent by broadcast, to the multicast group `239.255.90.10` and straight to remembered devices' last addresses, with its name, an 8-byte key id and its TCP port. Only private and link-local addresses get an answer. The sender connects to the address the answer came from and runs Noise XX between the two devices' long-term X25519 keys (`identity.key`, next to the config file; Android leaves it out of backups); the channel's keys come from that handshake. Inside the channel the receiver commits to a random number before the sender sends its own, then reveals it, and both screens show a check number derived from the two and the channel, so a device in the middle matches it one time in a million per try. A device is remembered only when you tick Remember and the transfer finishes, and one that comes back with another key under a remembered name gets a red warning.
- Being visible: the desktop app while it runs, the Android app while it is on screen, the TUI on its Receive screen and the CLI during `rusp listen`. One request is asked about at a time (others are told the device is busy), connections are rate-limited per address, an offer of more than 4 MiB from a device you haven't remembered is refused before anyone is asked, an unanswered request is declined after a minute, and blocked devices are told the device is busy.
- Six-digit codes need rusp 0.2 or newer on both sides. Word codes, and codes chosen with `--code`, work between 0.1 and 0.2 in both directions, except a chosen code of exactly six digits, which 0.2 reads as a six-digit code.

## Project layout

```text
crates/rusp-core   protocol, crypto, relay (client + server), LAN discovery, transfer engine
crates/rusp-cli    the `rusp` binary: send / receive / relay / config / tui
crates/rusp-tui    ratatui terminal UI
crates/rusp-direct direct Wi-Fi links on Windows, for the app, the CLI and the TUI
                   (Android's are in app/src-tauri, the plan and handover in rusp-core)
app/               Leptos frontend (Rust → WASM, built by Trunk)
app/src-tauri      Tauri 2 backend for desktop and Android
```

## Compared with croc

The workflow and ideas are the same: codes, a relay, LAN discovery and resume. The wire protocol is rusp's own, so rusp and croc clients cannot talk to each other.
There is no public rusp relay: host your own (it's one command) or stay on the local network.
Not yet implemented: compression, sending from stdin as a file, and picking whole folders in the Android app (pick files there).

## License

[MIT](LICENSE)
