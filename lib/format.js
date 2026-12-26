const { TEXTS } = require('./texts');

// Records come from strangers, and invisible control codes in them could change
// the colors or the title of the terminal, or fake a line of our output. This
// shows each one as \uFFFD, the usual character for "can't be displayed".
function hideControlCodes(text) {
  return String(text).replace(/[\p{Cc}\p{Cf}]/gu, '\uFFFD');
}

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

  return columns.map((column) => hideControlCodes(column)).join('\t');
}

// Turns a list of results into JSON. JSON.stringify leaves some control codes as
// they are, so we write those as \u009b, for example. Programs that read the JSON
// still get the original text.
function formatJson(results) {
  return JSON.stringify(results, null, 2).replace(
    /[\u007F-\u009F]/g,
    (char) => `\\u${char.codePointAt(0).toString(16).padStart(4, '0')}`
  );
}

module.exports = { formatJson, formatLine, hideControlCodes };
