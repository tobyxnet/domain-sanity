# domain-sanity

[![CI](https://github.com/tobyxnet/domain-sanity/actions/workflows/ci.yml/badge.svg)](https://github.com/tobyxnet/domain-sanity/actions/workflows/ci.yml)

A small command line tool that reads a list of domains, counts the SPF lookups of each and checks their MX and DMARC records.

Why would you want that? SPF only allows 10 DNS lookups per check. Anything above makes SPF fail. Every mail service you add with an `include:` brings its own lookups along, but you have to traverse the lookups to count.

My coding endeavors are sparse, expect small steps, and be nice. I try to adhere to best practices, because I'm cool.

## Install

You need [Node.js](https://nodejs.org) 22.19 or newer and [pnpm](https://pnpm.io). Then:

```sh
git clone https://github.com/tobyxnet/domain-sanity.git
cd domain-sanity
pnpm install
pnpm add -g .
```

The last line makes the `domain-sanity` command available everywhere on your computer. If pnpm complains that its global bin directory isn't in PATH, run `pnpm setup`, open a new terminal, go back to the folder and try that line again. To remove the command, run `pnpm remove -g domain-sanity`.

If you don't want to install the command, use `./cli.js` instead of `domain-sanity` inside the folder.

## Use

Check a single domain:

```sh
domain-sanity example.com
```

Or several at once:

```sh
domain-sanity example.com github.com
```

Or put your domains in a text file, one per line. Blank lines and lines starting with `#` are skipped. If a line isn't a domain, you're told which one, and nothing is checked until you fix it. There's an example you can try:

```sh
domain-sanity domains.example.txt
```

```
OK	SPF	0	example.com
OK	MX	1	example.com	NULL RECORD
OK	DMARC	1	example.com	policy is reject
OK	SPF	1	gmail.com
OK	MX	5	gmail.com
WARN	DMARC	1	gmail.com	policy is none, change to quarantine or reject in due time
OK	SPF	10	github.com
OK	MX	1	github.com
OK	DMARC	1	github.com	policy is quarantine
ERROR	SPF	-	does-not-exist-x7q2.com	does-not-exist-x7q2.com has no SPF record
ERROR	MX	0	does-not-exist-x7q2.com	NO RECORDS
ERROR	DMARC	0	does-not-exist-x7q2.com	NO RECORDS
```

You get one line per check, with these columns:

1. `OK`, `WARN` (it works, but you should fix it), `OVER` (too many SPF lookups), `ERROR` or `UNKNOWN` (the DNS lookup failed, so try again)
2. The check: `SPF`, `MX` or `DMARC`
3. The number of SPF lookups, or of MX or DMARC records
4. The domain
5. Details, if there are any

When a domain is `OVER`, the details show what each part of the SPF record costs, most expensive first. An `include:` costs one lookup plus everything inside it. After 50 lookups the tool stops counting and shows `>50`.

```
OVER	SPF	13	a.example	include:big.example 9, include:small.example 3, mx 1
```

An SPF record with `+all` (or just `all`) lets anyone send as your domain, so that's an error. The same goes for terms that match every address, like `ip4:0.0.0.0/0`. A misspelled term like `includ:` or an invalid value like `ip4:1.2.3` is an error too, because it makes the whole record invalid. So is a second `redirect=`. With `?all`, or neither an `all` nor a `redirect=`, the record has no opinion on senders it doesn't list. That works, but it hardly protects you, so you get a `WARN` and should change it to `~all` or `-all`.

If a term finds nothing, for example because `a:old.example` doesn't exist anymore, you get a `WARN` and should remove it. If the name can be registered again, someone else could take it and send as your domain. With more than 2 of those, it's an error, because mail servers may then reject the whole record.

For MX, every mail server needs an IP address. A domain that doesn't take mail should say so with a null record (a single `.` as the mail server), so `NULL RECORD` is OK and `NO RECORDS` is an error.

MX and SPF are intertwined: a domain with a null record can't get bounces or replies, so it shouldn't send mail either. Its SPF record has to be exactly `v=spf1 -all`, anything else is an error. If your domain only sends mail, give it a real MX record that accepts bounces.

Some mail senders, like Stripe or Forward Email, use a bounce subdomain of yours as the return path (something like `bounce.example.com`). This is a technically advanced setup, because bounces lead somewhere sensible, however SPF checks the return path, not the From address people see, so mail sent that way is checked against the SPF record of the subdomain, not the one of your main domain. That's why a missing `include:` isn't reported as a problem. Some senders want one on your main domain anyway, so follow their setup instructions. The tool can't guess the subdomain, so add it to your list if you want it checked. If you don't know what I'm talking about, I currently don't have a way of explaining it better.

For DMARC, there has to be a policy. `none` is merely OK for a start in 2026, but that's only monitoring and offers no spoof protection whatsoever, so you get a `WARN` and should change it to `quarantine` or `reject` in due time. Subdomains without their own record inherit the policy of their parent domain. You also get a `WARN` for `sp=none`, because it leaves those subdomains unprotected, and for `quarantine` with a `pct` under 100 or with `t=y`, because then some or all of the mail is treated like `none`.

The columns are separated by tabs, so you can pipe the output into other tools.

If you know which mail services a domain should use, you can require their includes. Here's a few examples for common providers:

```sh
domain-sanity --require-include spf.forwardemail.net example.com
domain-sanity --require-include spf.messagingengine.com example.com
domain-sanity --require-include icloud.com example.com
```

You then get an `ERROR` if the include is missing, if it comes after the `all` and is never used, or if it doesn't allow the service to send, like `-include:`. It can also be inside another included record. Use the option several times for several services.

The same works for mail servers, a few examples:

```sh
domain-sanity --require-mx mx1.forwardemail.net --require-mx mx2.forwardemail.net example.com
domain-sanity --require-mx eu1-smtp.messagingengine.com --require-mx eu2-smtp.messagingengine.com example.com
domain-sanity --require-mx mx01.mail.icloud.com --require-mx mx02.mail.icloud.com example.com
```

Here you get an `ERROR` if one of them is missing, but also if there's any other mail server, because that one would get some of your mail.

The exit code is there for scripts:

| Code | Meaning |
| ---- | ------- |
| 0 | All good, or only warnings |
| 1 | At least one domain has a problem |
| 2 | Something you typed is wrong or missing: a domain, a file or one of its lines, or an option |
| 3 | No problems found, but some DNS lookups failed |

For other programs, `--json` prints the results as a JSON list instead:

```sh
domain-sanity --json example.com
```

Instead of a text, each result has a list of `findings`. A finding has a `code` that stays the same even if we change our wording, and `values` that say more about it:

```json
{
  "check": "DMARC",
  "domain": "gmail.com",
  "status": "WARN",
  "count": 1,
  "findings": [
    {
      "code": "DMARC_POLICY_NONE",
      "values": { "policy": "none", "domain": "gmail.com" }
    }
  ]
}
```

All codes are in [lib/findings.js](lib/findings.js).

## Use it in your own code

`checkDomain` runs the same checks and returns the same results as `--json`. It needs a resolver for the DNS lookups. That can be the one from Node, or [tangerine](https://github.com/forwardemail/nodejs-dns-over-https-tangerine), which the command uses:

```js
const dns = require('node:dns');
const { checkDomain } = require('domain-sanity');

async function main() {
  const results = await checkDomain('example.com', dns.promises, {
    requiredIncludes: ['spf.forwardemail.net'],
    requiredMx: ['mx1.forwardemail.net', 'mx2.forwardemail.net']
  });

  for (const { check, status, findings } of results) {
    console.log(check, status, findings);
  }
}

main();
```

The last argument is optional.

## What it doesn't do (yet)

- It only checks SPF, MX and DMARC.
- For DMARC, it only looks at the policy and what weakens it, not at the reporting addresses or other settings.
- For MX, it only looks up the mail servers. It doesn't connect to them.
- An `include:` with a macro in it (like `%{i}`) counts as one lookup, but isn't followed. The real answer depends on who is sending the mail.
- SPF has a few other limits, like the one on the number of mail servers behind an `mx`. Those aren't checked.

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
