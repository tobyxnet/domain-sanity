const { normalize } = require('./domain-name');
const { FindingError, createFinding } = require('./findings');
const { getMxRecords, resolves } = require('./mx');
const { hasValidValue } = require('./spf-values');
const { getTxtRecords } = require('./txt');

// An SPF record starts with "v=spf1", followed by a space or nothing
// (RFC 7208, section 4.5). Only a normal space counts, not a tab for example.
const SPF_PREFIX = /^v=spf1( |$)/i;

// Terms can only have plain visible characters. A domain like münchen.test has
// to be written as xn--mnchen-3ya.test.
const VISIBLE_CHARACTERS = /^[!-~]+$/;

async function getSpfRecord(domain, resolver) {
  const txtRecords = await getTxtRecords(domain, resolver);
  const spfRecords = txtRecords.filter((record) => SPF_PREFIX.test(record));

  if (spfRecords.length > 1) {
    throw new FindingError('SPF_MULTIPLE_RECORDS', {
      domain,
      count: spfRecords.length
    });
  }

  return spfRecords[0] ?? null;
}

// Is this record exactly "v=spf1 -all", meaning "this domain sends no mail"?
function isDenyAll(record) {
  return /^v=spf1 +-all *$/i.test(record);
}

// More lookups than this make SPF fail with a permerror (RFC 7208, section 4.6.4)
const MAX_LOOKUPS = 10;

// Servers may also give up after more than 2 lookups that find nothing
// (RFC 7208, section 4.6.4)
const MAX_VOID_LOOKUPS = 2;

// We keep counting past the limit to show the real number, but not forever:
// includes can branch out endlessly without ever forming a loop
const STOP_COUNTING_AFTER = 50;

// Terms that make the receiving server do a DNS lookup (RFC 7208, section 4.6.4).
// ip4, ip6 and all are answered from the record itself, and exp is
// explicitly left out of the count.
const LOOKUP_TERMS = new Set([
  'include',
  'a',
  'mx',
  'ptr',
  'exists',
  'redirect'
]);

// Mechanisms that are valid in an SPF record. We'll use those to determine
// invalid mechanisms that make an SPF record invalid.
const MECHANISMS = new Set([
  'include',
  'a',
  'mx',
  'ptr',
  'exists',
  'all',
  'ip4',
  'ip6'
]);

// Splits a term like "~include:_spf.example.com" into its name ("include")
// and value ("_spf.example.com"). `text` is the term without its qualifier
// (+, -, ~ or ?). We also extract the `sign`, and an empty sign is treated
// as +. `hasSign` says if there really was one. And finally, we now extract the
// separator, which is the character after the name (:, = or /), it will be empty
// if there is none.
function parseTerm(term) {
  const hasSign = /^[+\-~?]/.test(term);
  const sign = hasSign ? term[0] : '+';
  const text = term.replace(/^[+\-~?]/, '').toLowerCase();
  const match = /^([a-z][\w.-]*)([:=/]?)(.*)$/.exec(text);
  if (!match) {
    return { sign, hasSign, text, name: '', separator: '', value: '' };
  }

  const [, name, separator, value] = match;
  return { sign, hasSign, text, name, separator, value };
}

// The modifiers that SPF defines. Each can only be there once (RFC 7208,
// section 6). exp is an explanation for rejected mail and changes nothing else.
const MODIFIERS = ['redirect', 'exp'];

// Terms with a "=" are modifiers. Servers ignore the ones they don't know, like
// foo=bar or include=b.test. But a modifier can't have a sign, so something like
// +foo=bar is invalid and we have to keep it. The same goes for one with an
// invisible character in it.
function isIgnored({ name, separator, hasSign, text }) {
  return (
    separator === '=' &&
    !hasSign &&
    !MODIFIERS.includes(name) &&
    VISIBLE_CHARACTERS.test(text)
  );
}

// Skips "v=spf1", splits the rest of the record at its spaces, and leaves out the
// terms that servers ignore. A tab or a non-breaking space doesn't separate terms,
// so it stays in the term and makes it invalid (RFC 7208, section 4.6.1).
function parseTerms(record) {
  return record
    .split(/ +/)
    .slice(1)
    .filter((term) => term !== '') // Left over from spaces at the end
    .map((term) => parseTerm(term))
    .filter((term) => !isIgnored(term));
}

// "all" matches every sender, so servers stop reading at the first one. Returns
// the terms up to there, including the "all" itself.
function getUsedTerms(terms) {
  const allIndex = terms.findIndex((term) => term.name === 'all');
  return allIndex === -1 ? terms : terms.slice(0, allIndex + 1);
}

// Does this term match every sender? The number after a slash says how much of
// the address has to match, so with /0 nothing has to: ip4:0.0.0.0/0 or a//0
function matchesEveryone({ name, text }) {
  return (
    name === 'all' ||
    (['ip4', 'ip6', 'a', 'mx'].includes(name) && /\/0(\/\/|$)/.test(text))
  );
}

function isValidTerm(term) {
  if (!VISIBLE_CHARACTERS.test(term.text)) {
    return false;
  }

  if (term.separator === '=' && term.hasSign) {
    return false;
  }

  const isKnown = MECHANISMS.has(term.name) || MODIFIERS.includes(term.name);
  return isKnown && hasValidValue(term);
}

// Throws an error if the record breaks the rules, because servers then ignore
// all of it. `domain` is only used to say whose record it is.
function checkSyntax(terms, domain) {
  // Servers check the syntax of the whole record first, so an invalid term
  // is an error even after "all" (RFC 7208, section 4.6)
  const invalid = terms.find((term) => !isValidTerm(term));
  if (invalid) {
    const { hasSign, sign, text } = invalid;
    throw new FindingError('SPF_INVALID_TERM', {
      domain,
      term: hasSign ? sign + text : text
    });
  }

  for (const name of MODIFIERS) {
    if (terms.filter((term) => term.name === name).length > 1) {
      throw new FindingError('SPF_REPEATED_MODIFIER', { domain, name });
    }
  }
}

// Throws an error if the record lets everyone in
function checkNotOpen(terms, domain) {
  const open = getUsedTerms(terms).find(
    (term) => term.sign === '+' && matchesEveryone(term)
  );
  if (open) {
    throw new FindingError('SPF_OPEN_TO_EVERYONE', {
      domain,
      term: open.name === 'all' ? '+all' : open.text
    });
  }
}

// Lists the terms of a domain's SPF record that cost DNS lookups, and how many
// each one costs, including the lookups in the records it points to
async function getSpfCosts(domain, resolver) {
  const path = { domains: [], letsSendersIn: true };
  return collectCosts(domain, resolver, path, { lookups: 0 });
}

// `path` says how we got to this record:
// - domains: the ones we came through, to detect include loops
// - letsSendersIn: false once we came through something like -include:b.test.
//   Whoever b.test accepts is then rejected, so it's harmless if that's everyone
//
// `counter` is shared by all nested records, to know when to stop.
async function collectCosts(domain, resolver, path, counter) {
  const domains = [...path.domains, domain];
  if (path.domains.includes(domain)) {
    throw new FindingError('SPF_LOOP', { domains });
  }

  const record = await getSpfRecord(domain, resolver);
  if (!record) {
    throw new FindingError('SPF_NO_RECORD', { domain });
  }

  const terms = parseTerms(record);

  checkSyntax(terms, domain);
  if (path.letsSendersIn) {
    checkNotOpen(terms, domain);
  }

  // Terms after "all" are never used, so they don't cost anything
  const usedTerms = getUsedTerms(terms);
  const hasAll = usedTerms.some((term) => term.name === 'all');

  const costs = [];
  for (const { text, name, value, sign } of usedTerms) {
    if (!LOOKUP_TERMS.has(name)) {
      continue;
    }

    // A redirect is ignored when the record has an "all" mechanism
    // (RFC 7208, section 6.1)
    if (name === 'redirect' && hasAll) {
      continue;
    }

    counter.lookups += 1;
    if (counter.lookups > STOP_COUNTING_AFTER) {
      throw new FindingError('SPF_STOPPED_COUNTING');
    }

    let lookups = 1;

    // include and redirect load another record, whose lookups count too.
    // Macros like %{i} depend on the sender, so we can't follow those.
    if ((name === 'include' || name === 'redirect') && !value.includes('%')) {
      const nested = await collectCosts(
        value,
        resolver,
        { domains, letsSendersIn: path.letsSendersIn && sign === '+' },
        counter
      );
      lookups += sumLookups(nested);
    }

    costs.push({ term: text, lookups });
  }

  return costs;
}

// Does the record say nothing about senders it doesn't list? That's the case
// with "?all", or without any "all". Returns the domain whose record it is, or
// null if there is a clear answer. Only call this after getSpfCosts, which
// reports missing records and loops.
async function findNeutralDomain(domain, resolver) {
  const terms = parseTerms(await getSpfRecord(domain, resolver));

  const all = terms.find((term) => term.name === 'all');
  if (all) {
    return all.sign === '?' ? domain : null;
  }

  // Without an "all", a redirect hands the decision to another record
  const redirect = terms.find((term) => term.name === 'redirect');
  if (!redirect) {
    return domain;
  }

  // Macros like %{i} depend on the sender, so we can't tell
  return redirect.value.includes('%')
    ? null
    : findNeutralDomain(redirect.value, resolver);
}

// Does the record of this domain accept every sender? It can also do that through
// an include or a redirect.
async function acceptsEveryone(domain, resolver) {
  const terms = getUsedTerms(parseTerms(await getSpfRecord(domain, resolver)));
  const hasAll = terms.some((term) => term.name === 'all');

  for (const term of terms) {
    if (term.sign !== '+' || (term.name === 'redirect' && hasAll)) {
      continue;
    }

    if (await coversEveryone(term, resolver)) {
      return true;
    }
  }

  return false;
}

// Like matchesEveryone, but also looks into the record that an include or a
// redirect points to. Macros like %{i} depend on the sender, so we can't tell.
async function coversEveryone(term, resolver) {
  if (term.name === 'include' || term.name === 'redirect') {
    return !term.value.includes('%') && acceptsEveryone(term.value, resolver);
  }

  return matchesEveryone(term);
}

// Finds a term like ?include:b.test, where b.test accepts everyone. Servers use
// the first term that matches, so they have no opinion on any sender and never
// get to a -all behind it. Returns null if there is no such term. A plain ?all is
// left to findNeutralDomain. Only call this after getSpfCosts, which reports
// missing records and loops.
async function findNeutralTerm(domain, resolver) {
  const terms = getUsedTerms(parseTerms(await getSpfRecord(domain, resolver)));
  const hasAll = terms.some((term) => term.name === 'all');

  for (const term of terms) {
    if (
      term.sign === '?' &&
      term.name !== 'all' &&
      (await coversEveryone(term, resolver))
    ) {
      return { domain, term: term.sign + term.text };
    }
  }

  // Without an "all", a redirect hands the decision to another record
  const redirect = terms.find((term) => term.name === 'redirect');
  return redirect && !hasAll && !redirect.value.includes('%')
    ? findNeutralTerm(redirect.value, resolver)
    : null;
}

// Does this term look something up and find nothing? `domain` is the one whose
// record it's in, because a plain "a" or "mx" means that domain itself.
async function isVoid({ name, separator, value }, domain, resolver) {
  const host = separator === ':' ? value.split('/')[0] : domain;
  switch (name) {
    case 'a': {
      return !(await resolves(host, resolver));
    }

    // exists only ever looks for IPv4 addresses (RFC 7208, section 5.7)
    case 'exists': {
      return !(await resolves(host, resolver, ['resolve4']));
    }

    case 'mx': {
      const records = await getMxRecords(host, resolver);
      return records.length === 0;
    }

    // The others look nothing up, or depend on the sender, like ptr
    default: {
      return false;
    }
  }
}

// Lists the terms that find nothing, including the ones in included records.
// Only call this after getSpfCosts, which reports missing records and loops.
async function findVoidTerms(domain, resolver) {
  const terms = getUsedTerms(parseTerms(await getSpfRecord(domain, resolver)));
  const hasAll = terms.some((term) => term.name === 'all');

  const found = [];
  for (const term of terms) {
    // Macros like %{i} depend on the sender, so we can't look those up, and a
    // redirect is ignored next to an "all"
    if (term.value.includes('%') || (term.name === 'redirect' && hasAll)) {
      continue;
    }

    if (term.name === 'include' || term.name === 'redirect') {
      found.push(...(await findVoidTerms(term.value, resolver)));
    } else if (await isVoid(term, domain, resolver)) {
      found.push({ term: term.text, domain });
    }
  }

  return found;
}

// Does an include really allow its senders? Returns null if it does, or a
// finding that says why not. It can also be inside another included record.
// Only call this after getSpfCosts, which reports missing records and loops.
async function findIncludeProblem(domain, include, resolver) {
  const values = { domain, include };
  const isWanted = (term) =>
    term.name === 'include' && normalize(term.value) === normalize(include);

  const terms = parseTerms(await getSpfRecord(domain, resolver));
  const usedTerms = getUsedTerms(terms);
  const hasAll = usedTerms.some((term) => term.name === 'all');

  // Servers use the first term that matches, so we go in the same order
  for (const term of usedTerms) {
    if (isWanted(term)) {
      return term.sign === '+'
        ? null
        : createFinding('SPF_REQUIRED_INCLUDE_WRONG_SIGN', {
            ...values,
            sign: term.sign
          });
    }

    const leadsToOther =
      (term.name === 'include' && term.sign === '+') ||
      (term.name === 'redirect' && !hasAll);
    if (
      leadsToOther &&
      !term.value.includes('%') &&
      !(await findIncludeProblem(term.value, include, resolver))
    ) {
      return null;
    }
  }

  return terms.some((term) => isWanted(term))
    ? createFinding('SPF_REQUIRED_INCLUDE_UNUSED', values)
    : createFinding('SPF_REQUIRED_INCLUDE_MISSING', values);
}

function sumLookups(costs) {
  let sum = 0;
  for (const { lookups } of costs) {
    sum += lookups;
  }

  return sum;
}

module.exports = {
  MAX_LOOKUPS,
  MAX_VOID_LOOKUPS,
  STOP_COUNTING_AFTER,
  getSpfRecord,
  isDenyAll,
  getSpfCosts,
  findIncludeProblem,
  findNeutralDomain,
  findNeutralTerm,
  findVoidTerms,
  sumLookups
};
