const { TEXTS } = require('./texts');

// Turns one result of checkDomain into a line of text, with tabs between the
// columns
function formatLine({ check, domain, status, count, more, findings }) {
  let shownCount = count;
  if (count === null) {
    shownCount = '-';
  } else if (more) {
    shownCount = `>${count}`;
  }

  const columns = [status, check, shownCount, domain];
  if (findings.length > 0) {
    const texts = findings.map(({ code, values }) =>
      TEXTS[code](values, domain)
    );
    columns.push(texts.join('; '));
  }

  return columns.join('\t');
}

module.exports = { formatLine };
