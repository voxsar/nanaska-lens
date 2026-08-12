import test from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, verifyPassword, parseUserAgent, safeReturnPath } from '../src/security.js';

test('password hashes verify without storing plaintext', () => {
  const hash = hashPassword('a sufficiently long password');
  assert.equal(verifyPassword('a sufficiently long password', hash), true);
  assert.equal(verifyPassword('wrong password', hash), false);
  assert.equal(hash.includes('sufficiently'), false);
});
test('classifies common user agents', () => {
  assert.deepEqual(parseUserAgent('Mozilla/5.0 (iPhone) AppleWebKit Safari/605.1'), { browser: 'Safari', os: 'iOS', device: 'Mobile', bot: 0 });
  assert.equal(parseUserAgent('Googlebot/2.1').bot, 1);
});
test('return paths cannot escape the site', () => {
  assert.equal(safeReturnPath('/links/1'), '/links/1');
  assert.equal(safeReturnPath('//evil.test'), '/dashboard');
  assert.equal(safeReturnPath('https://evil.test'), '/dashboard');
});
