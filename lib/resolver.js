const Tangerine = require('tangerine');

// One resolver for the whole tool, so its cache is shared between lookups
module.exports = new Tangerine();
