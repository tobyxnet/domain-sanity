// Turns one result of checkDomain into a line of text, with tabs between the
// columns
function formatLine({ check, domain, status, count, more, details }) {
  let shownCount = count;
  if (count === null) {
    shownCount = '-';
  } else if (more) {
    shownCount = `>${count}`;
  }

  const columns = [status, check, shownCount, domain];
  if (details) {
    columns.push(details);
  }

  return columns.join('\t');
}

module.exports = { formatLine };
