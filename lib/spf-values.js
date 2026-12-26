const { isIPv4, isIPv6 } = require('node:net');

// Is this the number after the slash, as in 192.0.2.0/24? It can't be higher
// than `max` or start with an extra 0.
function isPrefixLength(text, max) {
  return /^(0|[1-9]\d*)$/.test(text) && Number(text) <= max;
}

// Is this an IP address, with or without a slash and a number after it?
function isNetwork(value, isAddress, max) {
  const [address, length, ...rest] = value.split('/');
  return (
    isAddress(address) &&
    (length === undefined || isPrefixLength(length, max)) &&
    rest.length === 0
  );
}

// Node accepts IPv6 addresses with a network card in them, like fe80::1%eth0,
// but SPF doesn't
function isPlainIPv6(address) {
  return isIPv6(address) && !address.includes('%');
}

// Could this be a domain? It needs at least one dot, and can't end in a number,
// because then it's an IP address.
function isDomainName(value) {
  // Macros like %{i} depend on the sender, so we can't check those
  if (value.includes('%')) {
    return true;
  }

  // A single dot at the end is allowed
  const labels = value.replace(/\.$/, '').split('.');
  return (
    labels.length > 1 &&
    labels.every((label) => label !== '' && !/[/:]/.test(label)) &&
    !/^\d+$/.test(labels[labels.length - 1])
  );
}

// a and mx can have a domain, a number for IPv4 and one for IPv6, and each of
// them is optional: a, a:b.test, a/24, a//64, a:b.test/24//64
function isHost(rest) {
  const match = /^(:[^/]+)?(\/\d+)?(\/\/\d+)?$/.exec(rest);
  if (!match) {
    // A macro can contain a slash itself, so we can't check that
    return rest.startsWith(':') && rest.includes('%');
  }

  const [, domain, length4, length6] = match;
  return (
    (!domain || isDomainName(domain.slice(1))) &&
    (!length4 || isPrefixLength(length4.slice(1), 32)) &&
    (!length6 || isPrefixLength(length6.slice(2), 128))
  );
}

// Is the value of this term valid? `term` comes from parseTerm, and its name has
// to be a known mechanism or "redirect" (RFC 7208, sections 5 and 6.1).
function hasValidValue({ name, separator, value }) {
  switch (name) {
    case 'all': {
      return separator === '';
    }

    case 'ip4': {
      return separator === ':' && isNetwork(value, isIPv4, 32);
    }

    case 'ip6': {
      return separator === ':' && isNetwork(value, isPlainIPv6, 128);
    }

    case 'a':
    case 'mx': {
      return isHost(separator + value);
    }

    case 'ptr': {
      return separator === '' || (separator === ':' && isDomainName(value));
    }

    case 'redirect': {
      return separator === '=' && isDomainName(value);
    }

    // include and exists
    default: {
      return separator === ':' && isDomainName(value);
    }
  }
}

module.exports = { hasValidValue, isDomainName };
