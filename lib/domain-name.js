// Could this be a domain? It needs at least one dot, and can't end in a number,
// because then it's an IP address.
function isDomainName(value) {
  // A single dot at the end is allowed
  const labels = value.replace(/\.$/, '').split('.');
  return (
    labels.length > 1 &&
    labels.every((label) => /^[^\s/:%]+$/.test(label)) &&
    !/^\d+$/.test(labels[labels.length - 1])
  );
}

// Upper or lower case and a dot at the end make no difference in a domain
function normalize(domain) {
  return domain.toLowerCase().replace(/\.$/, '');
}

module.exports = { isDomainName, normalize };
