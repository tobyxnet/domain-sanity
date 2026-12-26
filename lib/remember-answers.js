const { normalize } = require('./domain-name');

// Wraps a resolver so that it looks up each name only once and then repeats the
// first answer, even if that was an error. A check reads the same record in
// several steps, and a hostile DNS server could send a different one each time:
// first a harmless one, then one that leads us around in circles.
function rememberAnswers(resolver) {
  const answers = new Map();

  const remember = (method) => async (name) => {
    const key = `${method} ${normalize(name)}`;
    if (!answers.has(key)) {
      answers.set(key, resolver[method](name));
    }

    return answers.get(key);
  };

  return {
    resolveTxt: remember('resolveTxt'),
    resolveMx: remember('resolveMx'),
    resolve4: remember('resolve4'),
    resolve6: remember('resolve6')
  };
}

module.exports = { rememberAnswers };
