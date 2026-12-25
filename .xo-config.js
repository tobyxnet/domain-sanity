module.exports = {
  prettier: true,
  space: true,
  extends: ['xo-lass'],
  rules: {
    // We check domains one at a time on purpose
    'no-await-in-loop': 'off',
    // Top-level await only works in ES modules, and this project is CommonJS
    'unicorn/prefer-top-level-await': 'off'
  }
};
