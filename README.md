# instantchat-relay

Passes end-to-end encrypted messages between phones, and holds them in memory for people who are away. It cannot read them, writes nothing about them to disk, keeps no logs and has no accounts. Used by [instantchat](https://github.com/wijathemidja/vibeinstantchat) and minutex, and it works for minute too.

[How it works](https://github.com/wijathemidja/vibeinstantchat/blob/main/docs/ARCHITECTURE.md) · [What it can and cannot protect](https://github.com/wijathemidja/vibeinstantchat/blob/main/docs/SECURITY.md)

**Not independently audited.**

## Running it

The relay is one binary with no database and no configuration files. Everyone in a chat must use the same relay.

It holds messages for people who are away in memory, for up to a week, until they are collected. `-wait-memory` sets how many MB that may use (1024 by default). Restarting the relay loses them; phones send theirs again when they are next open.

```sh
git clone https://github.com/wijathemidja/instantchat-relay
cd instantchat-relay
CGO_ENABLED=0 go build -trimpath -o instantchat-relay .
./instantchat-relay -addr :443 -cert fullchain.pem -key privkey.pem
```

Or `docker build -t instantchat-relay .` and put it behind a TLS proxy. In that case **turn off the proxy's access logs**, since they record IP addresses.

That is the simple, plain form, meant for a home network. On the internet, use the sealed form below.

## Sealed, with a front door

Splitting the relay means no single server knows both who connects and which mailboxes they use.

| Server | Sees |
|---|---|
| Front door | IP addresses, connection times, amount of traffic |
| Relay | Mailboxes, push tokens, and the front door's address |

They should belong to **different hosting companies**, and ideally different people. One owner of both can put the halves back together.

```sh
# Relay. Creates the key file on first use and prints the end of the link.
./instantchat-relay -addr :443 -cert fullchain.pem -key privkey.pem -seal-key relay.key

# Front door, on the other server.
./instantchat-relay -addr :443 -cert fullchain.pem -key privkey.pem -front wss://relay.example.com/s1
```

The link for the app is the front door's address with the relay's key: `wss://door.example.com/s1#KEY`. Keep `relay.key` private and backed up: a new key means a new link for everyone. The key is separate from the TLS one.

If a TLS proxy sits in front of the front door, turn off its access logs.

## Onion address, for Ultra Secure

Add `-onion-addr 127.0.0.1:8788` to the relay, install Tor on the same machine and put this in its `torrc`:

```
HiddenServiceDir /var/lib/tor/instantchat/
HiddenServicePort 80 127.0.0.1:8788
```

Tor writes the address to `/var/lib/tor/instantchat/hostname`. Put both ways in one link:

`wss://door.example.com/s1?onion=ADDRESS.onion#KEY`

A relay with only an onion address works too: `ws://ADDRESS.onion/s1#KEY`.

## Notifications

Without this, people only see new messages when they open instantchat. Apple accepts notifications only from the app's own developer account, so this works for the official relay, or for an app you build yourself.

1. At developer.apple.com, open Certificates, Identifiers & Profiles → Keys and create a key with **Apple Push Notifications service (APNs)**, for the production environment.
2. Keep the `.p8` file outside this repository, readable only by the relay.
3. Start the relay with:

```sh
RELAY_APNS_KEY_FILE=/path/AuthKey_XXXXXXXXXX.p8 \
RELAY_APNS_KEY_ID=XXXXXXXXXX \
RELAY_APNS_TEAM_ID=YYYYYYYYYY \
./instantchat-relay ...
```

It prints `notifications on`. Registrations live only in memory: after a relay restart, each phone has to open instantchat once. They use roughly `-push-memory` MB (256 by default; allow a fifth more). When that is full, the phone not heard from for longest is forgotten until it opens instantchat again. The PC test tool passes the same variables to the relay it starts.

## In the app

Open Settings → Relay and paste the full link, `wss://your-host/s1#<key>`. Relays on the internet must use `-seal-key`; the app refuses plain ones. Only addresses on your home network may go without. The relay does not limit messages per day; only the app counts them.

## Working on it

`go vet ./... && go test -race ./...`. The apps include this repository as a submodule and test against it.

## Licence

Copyright (c) 2026 wijathemidja. Written by Claude (Anthropic), prompted by wijathemidja.

[CC BY-NC-ND 4.0](LICENSE): you may run it and share it unchanged, with credit, but not commercially. You may change it for yourself, but not share changed versions. The Go packages it uses keep their own licences.
