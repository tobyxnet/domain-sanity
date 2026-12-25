# domain-sanity

A small command line tool that reads a list of domains, counts the SPF lookups of each and checks their MX records.

Why would you want that? SPF only allows 10 DNS lookups per check. Anything above makes SPF fail. Every mail service you add with an `include:` brings its own lookups along, but you have to traverse the lookups to count.

My coding endeavors are sparse, expect small steps, and be nice. I try to adhere to best practices, because I'm cool.

## Install

You need [Node.js](https://nodejs.org) 22.19 or newer and [pnpm](https://pnpm.io). Then:

```sh
git clone https://github.com/tobyxnet/domain-sanity.git
cd domain-sanity
pnpm install
```

## Use

Check a single domain:

```sh
./cli.js example.com
```

Or put your domains in a text file, one per line. Blank lines and lines starting with `#` are skipped. There's an example you can try:

```sh
./cli.js domains.example.txt
```

```
OK	SPF	0	example.com
OK	MX	1	example.com	NULL RECORD
OK	SPF	1	gmail.com
OK	MX	5	gmail.com
OK	SPF	10	github.com
OK	MX	1	github.com
ERROR	SPF	-	does-not-exist-x7q2.com	does-not-exist-x7q2.com has no SPF record
ERROR	MX	0	does-not-exist-x7q2.com	NO RECORDS
```

You get one line per check, with these columns:

1. `OK`, `OVER` (too many SPF lookups) or `ERROR`
2. The check, `SPF` or `MX`
3. The number of SPF lookups or MX records
4. The domain
5. Details, if there are any

For MX, every mail server needs an IP address. A domain that doesn't take mail should say so with a null record (a single `.` as the mail server), so `NULL RECORD` is OK and `NO RECORDS` is an error.

MX and SPF are intertwined: a domain with a null record can't get bounces or replies, so it shouldn't send mail either. Its SPF record has to be exactly `v=spf1 -all`, anything else is an error. If your domain only sends mail, give it a real MX record that accepts bounces.

The columns are separated by tabs, so you can pipe the output into other tools.

The exit code is there for scripts:

| Code | Meaning |
| ---- | ------- |
| 0 | All good |
| 1 | At least one domain has a problem, or the file couldn't be read |
| 2 | You forgot the domain or file |

## What it doesn't do (yet)

- It only checks SPF and MX. Other things might be next because it's Christmas, like DMARC :D
- For MX, it only looks up the mail servers. It doesn't connect to them.
- An `include:` with a macro in it (like `%{i}`) counts as one lookup, but isn't followed. The real answer depends on who is sending the mail.
- SPF has a few other limits, like the one on lookups that find nothing. Those aren't checked.

## Development

```sh
pnpm test
pnpm lint
```

The tests use made-up DNS records, so they work offline.

## Thanks

DNS lookups are done by [tangerine](https://github.com/forwardemail/tangerine) by Forward Email, over HTTPS.

## License

[MIT](LICENSE)
