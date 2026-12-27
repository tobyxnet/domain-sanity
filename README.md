# domain-sanity

[![CI](https://github.com/tobyxnet/domain-sanity/actions/workflows/ci.yml/badge.svg)](https://github.com/tobyxnet/domain-sanity/actions/workflows/ci.yml)

A small command line tool that reads a list of domains, counts the SPF lookups of each and checks their MX and DMARC records.

Why would you want that? SPF only allows 10 DNS lookups per check. Anything above makes SPF fail. Every mail service you add with an `include:` brings its own lookups along, but you have to traverse the lookups to count.

My coding endeavors are sparse, expect small steps, and be nice. I try to adhere to best practices, because I'm cool.

## Install

You need [Node.js](https://nodejs.org) 22.19 or newer. Then:

```sh
npm install -g domain-sanity
```

This makes the `domain-sanity` command available everywhere on your computer. To remove it, run `npm uninstall -g domain-sanity`.

## Use

Check one domain, or several at once:

```sh
domain-sanity example.com
domain-sanity example.com github.com
```

Or put your domains in a text file, one per line. Blank lines and lines starting with `#` are skipped:

```sh
domain-sanity domains.txt
```

If a line isn't a domain, you're told which one, and nothing is checked until you fix it.

### The result

You get one line per check:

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

The columns are separated by tabs, so you can pipe the output into other tools:

1. The status, see below
2. The check: `SPF`, `MX` or `DMARC`
3. The number of SPF lookups, or of MX or DMARC records
4. The domain
5. Details, if there are any

| Status | Meaning |
| ------ | ------- |
| `OK` | All good |
| `WARN` | It works, but you should fix it |
| `OVER` | Too many SPF lookups |
| `ERROR` | Something is wrong or missing |
| `UNKNOWN` | The DNS lookup failed, so try again |

### Options

| Option | What it does |
| ------ | ------------ |
| `--json` | Prints the results as JSON, see [For scripts and other programs](#for-scripts-and-other-programs) |
| `--require-include <domain>` | Reports an error if the SPF record doesn't include this domain |
| `--require-mx <server>` | Reports an error if this mail server is missing, or if there are others that you didn't require |

If you know which mail service a domain should use, you can require its records. Use the options several times for several includes or servers. Here's a few examples for common providers:

```sh
# Forward Email
domain-sanity --require-include spf.forwardemail.net --require-mx mx1.forwardemail.net --require-mx mx2.forwardemail.net example.com

# Fastmail
domain-sanity --require-include spf.messagingengine.com --require-mx in1-smtp.messagingengine.com --require-mx in2-smtp.messagingengine.com example.com

# iCloud
domain-sanity --require-include icloud.com --require-mx mx01.mail.icloud.com --require-mx mx02.mail.icloud.com example.com
```

- **Includes:** you get an `ERROR` if the include is missing, if it comes after the `all` and is never used, or if it doesn't allow the service to send, like `-include:`. It can also be inside another included record.
- **Mail servers:** you get an `ERROR` if one of them is missing, but also if there's any other mail server, because that one would get some of your mail.

## What it checks

### SPF

| Your record | Status | Why |
| ----------- | ------ | --- |
| Needs more than 10 lookups | `OVER` | Anything above makes SPF fail |
| Has `+all`, just `all`, or something like `ip4:0.0.0.0/0` | `ERROR` | It lets anyone send as your domain |
| Has a misspelled term like `includ:`, an invalid value like `ip4:1.2.3`, or a second `redirect=` | `ERROR` | It makes the whole record invalid |
| Has `?all`, or neither an `all` nor a `redirect=` | `WARN` | It has no opinion on senders it doesn't list, so it hardly protects you. Change it to `~all` or `-all` |
| Has a `?` in front of something that matches everyone, like `?include:` of a domain with `+all` | `WARN` | Mail servers stop there and never reach your `-all`. Remove it |
| Has 1 or 2 terms that find nothing, like `a:old.example` | `WARN` | If the name can be registered again, someone else could take it and send as your domain. Remove it |
| Has more than 2 of those | `ERROR` | Mail servers may then reject the whole record |

When a domain is `OVER`, the details show what each part of the SPF record costs, most expensive first. An `include:` costs one lookup plus everything inside it. After 50 lookups the tool stops counting and shows `>50`.

```
OVER	SPF	13	a.example	include:big.example 9, include:small.example 3, mx 1
```

**Why isn't a missing `include:` a problem?** Some mail senders, like Stripe or Forward Email, use a bounce subdomain of yours as the return path (something like `bounce.example.com`). SPF checks the return path, not the From address people see, so that mail is checked against the SPF record of the subdomain, not the one of your main domain. The tool can't guess the subdomain, so add it to your list if you want it checked. Some senders want an include on your main domain anyway, so follow their setup instructions. If you want to be sure it's there, use `--require-include`.

### MX

| Your record | Status | Why |
| ----------- | ------ | --- |
| Has a mail server without an IP address | `ERROR` | Mail can't be delivered there |
| Is missing (`NO RECORDS`) | `ERROR` | A domain that doesn't take mail should say so with a null record |
| Is a null record, a single `.` as the mail server (`NULL RECORD`) | `OK` | It clearly says that the domain takes no mail |
| Is a null record next to other mail servers | `ERROR` | They contradict each other |

MX and SPF are intertwined: a domain with a null record can't get bounces or replies, so it shouldn't send mail either. Its SPF record has to be exactly `v=spf1 -all`, anything else is an error. If your domain only sends mail, give it a real MX record that accepts bounces.

### DMARC

| Your record | Status | Why |
| ----------- | ------ | --- |
| Is missing, or has no valid policy | `ERROR` | There has to be a policy |
| Has `p=none` | `WARN` | It's merely OK for a start in 2026, but that's only monitoring and offers no spoof protection whatsoever. Change it to `quarantine` or `reject` in due time |
| Has `sp=none` | `WARN` | It leaves your subdomains unprotected |
| Has `p=quarantine` with a `pct` under 100, or with `t=y` | `WARN` | Some or all of the mail is treated like `none` |

Subdomains without their own record inherit the policy of their parent domain.

## For scripts and other programs

### Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | All good, or only warnings |
| 1 | At least one domain has a problem |
| 2 | Something you typed is wrong or missing: a domain, a file or one of its lines, or an option |
| 3 | No problems found, but some DNS lookups failed |

### JSON

```sh
domain-sanity --json example.com
```

`--json` prints a list of results. Instead of a text, each result has a list of `findings`. A finding has a `code` that stays the same even if we change our wording, and `values` that say more about it:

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

### In your own code

`checkDomain` runs the same checks and returns the same results as `--json`. It needs a resolver for the DNS lookups. That can be the one from Node, or [tangerine](https://github.com/forwardemail/tangerine), which the command uses:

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

You need [pnpm](https://pnpm.io).

```sh
git clone https://github.com/tobyxnet/domain-sanity.git
cd domain-sanity
pnpm install
pnpm test
pnpm lint
```

Inside the folder, use `./cli.js` instead of `domain-sanity`. There's an example list you can try: `./cli.js domains.example.txt`.

The tests use made-up DNS records, so they work offline.

## Thanks

DNS lookups are done by [tangerine](https://github.com/forwardemail/tangerine) by Forward Email, over HTTPS.

## License

[MIT](LICENSE)
