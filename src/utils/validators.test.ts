import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluatePasswordStrength,
  generateTunnelId,
  isValidEmail,
  isValidHostname,
  isValidIpOrCidr,
  isValidLocalOrigin,
  validateCreateTunnel,
  validateDnsRecord,
  validateDomainName,
  validatePasswordStrength,
  validateRegistrationInput,
  validateResetPasswordInput,
} from './validators';

test('generateTunnelId produces prefixed unique hex identifiers', () => {
  const a = generateTunnelId();
  const b = generateTunnelId();
  assert.match(a, /^tnl_[a-f0-9]{12}$/);
  assert.match(b, /^tnl_[a-f0-9]{12}$/);
  assert.notEqual(a, b);
});

test('validateCreateTunnel rejects empty and malformed inputs', () => {
  const result = validateCreateTunnel({
    name: '',
    connectorId: '',
    hostname: 'not a host',
    localOrigin: 'localhost:8080',
    protocol: 'HTTP/HTTPS',
    enabled: true,
  });
  assert.equal(result.valid, false);
  assert.ok(result.errors.name);
  assert.ok(result.errors.connectorId);
  assert.ok(result.errors.hostname);
  assert.ok(result.errors.localOrigin);
});

test('validateCreateTunnel accepts valid self-hosted tunnel config', () => {
  const result = validateCreateTunnel({
    name: 'Debian Home Media',
    connectorId: 'agt_deb_01',
    hostname: 'media.homelab.example',
    localOrigin: 'http://127.0.0.1:8096',
    protocol: 'HTTP/HTTPS',
    enabled: true,
  });
  assert.equal(result.valid, true);
  assert.deepEqual(result.errors, {});
});

test('hostname, origin, email, and CIDR validators enforce constraints', () => {
  assert.equal(isValidHostname('api.mcqueen.dev'), true);
  assert.equal(isValidHostname('-bad.example.com'), false);
  assert.equal(isValidLocalOrigin('http://127.0.0.1:3000'), true);
  assert.equal(isValidLocalOrigin('https://192.168.1.50:8443'), true);
  assert.equal(isValidLocalOrigin('ftp://127.0.0.1:21'), false);
  assert.equal(isValidEmail('ops@mcqueenlink.dev'), true);
  assert.equal(isValidEmail('invalid@'), false);
  assert.equal(isValidIpOrCidr('10.0.0.1/24'), true);
  assert.equal(isValidIpOrCidr('999.0.0.1'), false);
});

test('validateDnsRecord and validateDomainName check DNS integrity', () => {
  const badA = validateDnsRecord({ type: 'A', name: 'home', content: 'not-an-ip', ttl: 300 });
  assert.equal(badA.valid, false);
  assert.ok(badA.errors.content);

  const goodCname = validateDnsRecord({
    type: 'CNAME',
    name: 'app',
    content: 'ingress.mcqueen.example',
    ttl: 300,
  });
  assert.equal(goodCname.valid, true);

  assert.equal(validateDomainName('homelab.example').valid, true);
  assert.equal(validateDomainName('bad').valid, false);
  assert.equal(validatePasswordStrength('weak'), 'Password must be at least 10 characters.');
  assert.equal(validatePasswordStrength('StrongPass2026'), null);
});

test('evaluatePasswordStrength scores empty, weak, fair, good, and strong passwords', () => {
  assert.equal(evaluatePasswordStrength('').score, 0);
  assert.equal(evaluatePasswordStrength('').label, 'Empty');

  const short = evaluatePasswordStrength('Ab1!short');
  assert.equal(short.score, 1);
  assert.equal(short.label, 'Weak');
  assert.equal(short.checks.minLength, false);

  const fair = evaluatePasswordStrength('OnlyLettersHere');
  assert.equal(fair.score, 3); // minLength + upper/lower + length>=14

  const fairExact = evaluatePasswordStrength('OnlyLetters');
  assert.equal(fairExact.score, 2);
  assert.equal(fairExact.label, 'Fair');

  const good = evaluatePasswordStrength('GoodPass123');
  assert.equal(good.score, 3);
  assert.equal(good.label, 'Good');

  const strong = evaluatePasswordStrength('StrongPass123!');
  assert.equal(strong.score, 4);
  assert.equal(strong.label, 'Strong');
  assert.equal(strong.checks.hasSymbol, true);
});

test('validateRegistrationInput validates required fields, password match, and terms consent', () => {
  const invalid = validateRegistrationInput({
    fullName: 'A',
    email: 'not-an-email',
    password: 'weak',
    confirmPassword: 'different',
    workspaceName: 'x'.repeat(85),
    acceptTerms: false,
  });
  assert.equal(invalid.valid, false);
  assert.ok(invalid.errors.fullName);
  assert.ok(invalid.errors.email);
  assert.ok(invalid.errors.password);
  assert.ok(invalid.errors.confirmPassword);
  assert.ok(invalid.errors.workspaceName);
  assert.ok(invalid.errors.acceptTerms);

  const valid = validateRegistrationInput({
    fullName: 'Alex Rivera',
    email: 'alex@mcqueenlink.dev',
    password: 'StrongPassword123!',
    confirmPassword: 'StrongPassword123!',
    workspaceName: 'Alex Homelab',
    acceptTerms: true,
  });
  assert.equal(valid.valid, true);
  assert.deepEqual(valid.errors, {});
});

test('validateResetPasswordInput validates reset token length and matching strong password', () => {
  const invalid = validateResetPasswordInput({
    token: 'short',
    password: 'weak',
    confirmPassword: 'mismatch',
  });
  assert.equal(invalid.valid, false);
  assert.ok(invalid.errors.token);
  assert.ok(invalid.errors.password);
  assert.ok(invalid.errors.confirmPassword);

  const valid = validateResetPasswordInput({
    token: 'mql_reset_token_0123456789abcdef',
    password: 'NewStrongPassword9!',
    confirmPassword: 'NewStrongPassword9!',
  });
  assert.equal(valid.valid, true);
  assert.deepEqual(valid.errors, {});
});
