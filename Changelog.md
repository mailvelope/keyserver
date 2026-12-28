Mailvelope Key Server Changelog
===============================

v4.2.3
-------
__Dec 28, 2026__
  * [Security] Update mongodb to 7.10.1 (see README for MONGO_URI options)
  * Require Node.js 22+
  * Exclude local files such as .env from the Docker image
  * Fix clean tool removing keys if the database update fails
  * Extend unit tests and measure test coverage

v4.2.2
-------
__Dec 13, 2026__
  * [Security] Update nodemailer to 10.6.3
  * Store internationalized email domains in ASCII form
  * Fix duplicate user IDs that differ only in case

v4.2.1
-------
__May 28, 2026__
  * [Security] Update hapi to 21.4.9
  * Add Docker image and sample docker-compose.yml
  * Update dependencies

v4.2.0
-------
__Feb 15, 2026__
  * [Security] Update nodemailer to 8.0.1 and OpenPGP.js to 5.11.3
  * Add required BASE_URL setting for the public URL of the server
  * Update dependencies

v4.1.0
-------
__Sep 24, 2024__
  * Filter keys as described in the Abuse-Resistant OpenPGP Keystores draft
  * Check key ID collisions on key upload
  * Add optional rate limit for key upload per email address
  * Purge unverified keys with a TTL index, by default after 14 days
  * Support key IDs without 0x prefix and email addresses in angle brackets for /pks/lookup
  * Encrypt verification email by default and add comment header
  * Add tool to clean existing keys in the database
  * Unify responses to status code 200
  * Require Node.js 20+ and update dependencies

v4.0.0
-------
__Nov 3, 2023__
  * Migrate from koa to hapi and major refactoring
  * Upgrade OpenPGP.js to v5
  * Load configuration from .env file
  * Update dependencies

v3.0.0
-------
__Mar 4, 2019__
  * Add upload, update and removal for single user IDs
  * Migrate to koa 2 with async/await instead of generators
  * Use eslint instead of jscs/jshint
  * Use winston instead of npmlog
  * Use co-body directly instead of koa-body
  * Send email message with PGP inline not PGP/MIME
  * Use OpenPGP.js directly instead of nodemailer-openpgp plugin
  * Use native ES6 string templates instead of nodemailer template engine
  * Update OpenPGP.js to 4.4 and other dependencies

v2.0.0
-------
__Aug 15, 2017__

  * Add release npm script for travis deployment
  * Use eslint instead of jscs/jshint
  * Use ES6 destructuring
  * Replace grunt with npm scripts
  * Update dependencies

v1.0.0
-------
__Jun 13, 2016__

  * Initial release
