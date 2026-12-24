'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { analyzeText } = require('../src/rules');
const { SAMPLES } = require('../src/samples');

const ids = (r) => r.flags.map((f) => f.id);

test('fake job sample is high risk with fee + whatsapp + shortener flags', () => {
  const r = analyzeText(SAMPLES[0].text);
  assert.equal(r.verdict, 'high-risk');
  assert.ok(r.score >= 55, `score ${r.score}`);
  for (const id of ['money-fee-ask', 'whatsapp-telegram-redirect', 'url-shortener', 'too-good-salary']) {
    assert.ok(ids(r).includes(id), `missing ${id}: ${ids(r)}`);
  }
});

test('bank phishing sample is high risk with OTP + typosquat flags', () => {
  const r = analyzeText(SAMPLES[1].text);
  assert.equal(r.verdict, 'high-risk');
  for (const id of ['otp-bank-ask', 'account-threat', 'typosquatting']) {
    assert.ok(ids(r).includes(id), `missing ${id}: ${ids(r)}`);
  }
});

test('genuine interview sample is safe', () => {
  const r = analyzeText(SAMPLES[2].text);
  assert.equal(r.verdict, 'safe', `score ${r.score} flags ${ids(r)}`);
  assert.ok(r.positives.length >= 2);
});

test('OTP ask alone scores high', () => {
  const r = analyzeText('Sir, please share the OTP to verify your account and receive your refund.');
  assert.ok(ids(r).includes('otp-bank-ask'));
  assert.ok(r.score >= 28);
});

test('typosquatting naukri lookalike detected, official domain not flagged', () => {
  const bad = analyzeText('Apply now at naukrii-jobs.com for urgent hiring, limited seats!');
  assert.ok(ids(bad).includes('typosquatting'), ids(bad).join(','));
  const good = analyzeText('View your application status at https://www.naukri.com/mnjuser/profile');
  assert.ok(!ids(good).includes('typosquatting'));
  assert.ok(good.positives.some((p) => p.id === 'official-domain'));
});

test('brand-in-subdomain of unknown domain is flagged', () => {
  const r = analyzeText('Login at https://amazon.secure-login-check.com/verify to claim your refund today.');
  assert.ok(r.flags.length > 0);
  assert.ok(r.score >= 28, `score ${r.score} ${ids(r)}`);
});

test('shortener + urgency combination is suspicious or worse', () => {
  const r = analyzeText('Urgent! Your parcel is held. Pay customs charge now: bit.ly/parcel-pay');
  assert.ok(ids(r).includes('url-shortener'));
  assert.ok(ids(r).includes('urgency'));
  assert.notEqual(r.verdict, 'safe');
});

test('lottery bait detected', () => {
  const r = analyzeText('Congratulations! You won the KBC lottery prize of 25 lakh. Claim your prize now.');
  assert.ok(ids(r).includes('prize-lottery'));
});

test('investment guarantee detected', () => {
  const r = analyzeText('Double your money in 30 days with guaranteed returns, risk-free investment. Join telegram channel to start.');
  assert.ok(ids(r).includes('investment-scam'));
  assert.notEqual(r.verdict, 'safe');
});

test('plain friendly message is safe with zero flags', () => {
  const r = analyzeText('Hi Ayush, the team lunch is moved to 1 PM tomorrow. See you in the cafeteria near the main gate.');
  assert.equal(r.verdict, 'safe');
  assert.equal(r.flags.length, 0);
  assert.equal(r.score, 0);
});

test('every flag carries evidence and explanation', () => {
  const r = analyzeText(SAMPLES[0].text);
  for (const f of r.flags) {
    assert.ok(f.evidence && f.evidence.length > 3, f.id);
    assert.ok(f.explanation && f.explanation.length > 20, f.id);
    assert.ok(['critical', 'high', 'medium', 'low'].includes(f.severity));
  }
});

test('score is clamped to 0-100', () => {
  const r = analyzeText(SAMPLES[0].text + ' ' + SAMPLES[1].text);
  assert.ok(r.score <= 100 && r.score >= 0);
});
