# HermesSpyWhileIWork

A tiny x64 Windows IRC summarizer bot written in **Flat Assembler (FASM) assembly**.
It sits quietly in IRC channels on `irc.twistednet.org:6697` over TLS, records
what people say, and every 3 hours posts an AI-written summary of the
conversation back into each channel.

Built for and tested on a Dell Precision 7750 running Windows 11 x64.

## How it works

- `HermesSpyWhileIWork.asm` - the whole bot: Win64 PE, no C runtime, no
  dependencies beyond `KERNEL32.DLL`.
- **TLS**: spawns `openssl s_client -quiet -ign_eof` as a child process and
  talks IRC over its stdin/stdout pipes. This gives real TLS 1.2/1.3 with
  certificate verification handled by OpenSSL.
- **IRC**: handles PING/PONG, registration, optional NickServ IDENTIFY, JOIN,
  captures PRIVMSG lines from joined channels into a rolling transcript, and
  reconnects if the TLS child dies.
- **AI summary**: every `interval_seconds` (default 10800 = 3 h) it emails the
  transcript to an OpenAI-compatible chat-completions endpoint (OpenRouter by
  default) using the built-in `curl.exe`, then posts the returned summary to
  every configured channel in <=360-byte IRC lines.
- **Config**: `config.ini` next to the exe (`GetPrivateProfileString`).

## Build

Requires [FASM](https://flatassembler.net) (tested with 1.73.35).

```bat
build.cmd
```

or run `fasm HermesSpyWhileIWork.asm HermesSpyWhileIWork.exe`.
The repo vendors FASM's `INCLUDE/` headers; drop `fasm.exe` in the folder or
put it on `PATH`. `build.cmd` produces a ~260 KB standalone console exe.

## Configure

```bat
copy config.example.ini config.ini
```

Edit `config.ini`:

- `nick` / `user` - the bot's IRC identity. **`#twisted` is +R (registered
  users only)**, so use a registered nick and set `nickserv_account` +
  `nickserv_password` (or SASL is not implemented - NickServ IDENTIFY is
  sent on connect). Without that, the bot joins `#dev` and logs the `477`
  rejection for `#twisted`.
- `openssl=` - full path to `openssl.exe`. If empty, `openssl` must be on PATH.
- `api_key_env` - environment variable holding the OpenRouter (or other
  OpenAI-compatible) API key, e.g. `OPENROUTER_API_KEY`. Alternatively put
  `api_key=` directly in the local `config.ini` (never commit it).
- `model`, `endpoint`, `interval_seconds` - summarizer settings.

`config.ini`, `*.log` and work files are git-ignored.

## Run

```bat
start-bot.cmd
```

or `HermesSpyWhileIWork.exe`. Console logs show connects, joins and summaries.
Stop with Ctrl+C / closing the console.

## Privacy & security notes

- Only messages from channels listed in `channels` are recorded. Nothing is
  sent anywhere except the configured AI endpoint.
- Transcripts are sent to the AI provider for summarizing; that is the point
  of the bot - don't run it in channels whose content can't go to that API.
- The transcript buffer is in-memory and cleared after a successful summary.
- `api_key` and `nickserv_password` live only in the local ignored
  `config.ini` / environment.

## License

MIT - see LICENSE. FASM's `INCLUDE/` headers are part of FASM and retain
their own license.
