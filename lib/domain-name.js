// The longest a name and each of its parts can be in DNS (RFC 1035, section
// 2.3.4). The 253 don't count a dot at the end.
const MAX_LENGTH = 253;
const MAX_LABEL_LENGTH = 63;

// Can this be looked up like a domain? It needs at least one dot, and can't end
// in a number, because then it's an IP address. SPF records can contain some
// odd characters, so this only rejects the ones that can't be right.
function canLookUp(value) {
  // A single dot at the end is allowed
  const name = value.replace(/\.$/, '');
  const labels = name.split('.');
  return (
    name.length <= MAX_LENGTH &&
    labels.length > 1 &&
    labels.every(
      (label) => label.length <= MAX_LABEL_LENGTH && /^[^\s/:%]+$/.test(label)
    ) &&
    !/^\d+$/.test(labels[labels.length - 1])
  );
}

// Is this a domain that someone could have typed in? Unlike canLookUp, it also
// rejects mail addresses.
function isDomainName(value) {
  return canLookUp(value) && !value.includes('@');
}

// Upper or lower case and a dot at the end make no difference in a domain
function normalize(domain) {
  return domain.toLowerCase().replace(/\.$/, '');
}

module.exports = { canLookUp, isDomainName, normalize };
