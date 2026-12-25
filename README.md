# domain-sanity

A small command line tool that reads a list of domains and counts the SPF lookups of each.

Why would you want that? SPF only allows 10 DNS lookups per check. Anything above makes SPF fail. Every mail service you add with an `include:` brings its own lookups along, but you have to traverse the lookups to count.

I'm building this to learn as a hobby dev, so expect small steps.

## Install

You need [Node.js](https://nodejs.org) 22.19 or newer and [pnpm](https://pnpm.io). Then:

```sh
git clone https://github.com/tobyxnet/domain-sanity.git
cd domain-sanity
pnpm install
```

## Use

Put your domains in a text file, one per line. Blank lines and lines starting with `#` are skipped. There's an example you can try:

```sh
./cli.js domains.example.txt
```

```
OK	0	example.com
OK	1	gmail.com
OK	10	github.com
ERROR	-	does-not-exist-x7q2.com	does-not-exist-x7q2.com has no SPF record
```

You get `OK`, `OVER` or `ERROR`, then the number of lookups and the domain. Errors also say what went wrong. The columns are separated by tabs, so you can pipe the output into other tools.

The exit code is there for scripts:

| Code | Meaning |
| ---- | ------- |
| 0 | All good |
| 1 | At least one domain has a problem, or the file couldn't be read |
| 2 | You forgot the file |

## What it doesn't do (yet)

- It only checks SPF. MX records might be next. And other things because it's Christmas.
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
