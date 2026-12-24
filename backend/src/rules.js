'use strict';

/**
 * ScamShield rule engine.
 * Pure, dependency-free cybersecurity heuristics. Every rule returns a flag
 * with evidence so the user can see *why* a message scored the way it did.
 */

const OFFICIAL_DOMAINS = {
  naukri: ['naukri.com'],
  linkedin: ['linkedin.com'],
  amazon: ['amazon.in', 'amazon.com'],
  hdfcbank: ['hdfcbank.com'],
  hdfc: ['hdfcbank.com'],
  sbi: ['sbi.co.in', 'onlinesbi.sbi'],
  icicibank: ['icicibank.com'],
  icici: ['icicibank.com'],
  paytm: ['paytm.com'],
  google: ['google.com'],
  microsoft: ['microsoft.com'],
  infosys: ['infosys.com'],
  tcs: ['tcs.com'],
  flipkart: ['flipkart.com'],
  phonepe: ['phonepe.com'],
  gpay: ['pay.google.com'],
  irctc: ['irctc.co.in'],
  internshala: ['internshala.com'],
  indeed: ['indeed.com'],
};

const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'cutt.ly', 'is.gd', 'shorturl.at', 'rebrand.ly', 'ow.ly', 'goo.gl', 's.id', 'v.gd'];
const SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.buzz', '.icu', '.rest', '.loan', '.gq', '.tk', '.ml', '.cf', '.work', '.online', '.site'];

function snippet(text, index, length) {
  const start = Math.max(0, index - 35);
  const end = Math.min(text.length, index + length + 35);
  return (start > 0 ? '…' : '') + text.slice(start, end).replace(/\s+/g, ' ').trim() + (end < text.length ? '…' : '');
}

function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)
      );
    }
  }
  return dp[a.length][b.length];
}

function extractUrls(text) {
  const matches = text.match(/\b(?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s]*)?/gi) || [];
  return matches
    .map((u) => u.replace(/[),.;]+$/, ''))
    .filter((u) => !/^\d+\.\d+$/.test(u));
}

function hostnameOf(url) {
  try {
    return new URL(url.startsWith('http') ? url : `https://${url}`).hostname.toLowerCase();
  } catch {
    return url.split('/')[0].toLowerCase();
  }
}

const TEXT_RULES = [
  {
    id: 'otp-bank-ask',
    title: 'Asks for OTP, PIN or banking secrets',
    severity: 'critical', points: 35,
    pattern: /\b(share|send|tell|enter|provide|verify with)\b[^.\n]{0,40}\b(otp|pin|cvv|password|upi pin|net ?banking|bank (account )?details|card number)\b|\b(otp|upi pin|cvv)\b[^.\n]{0,30}\b(share|send|required|to (verify|confirm|receive))\b/i,
    explanation: 'No bank, company or government office ever needs your OTP, UPI PIN, CVV or password. Anyone asking is trying to take money from your account.',
  },
  {
    id: 'money-fee-ask',
    title: 'Asks for money, fee or deposit',
    severity: 'critical', points: 32,
    pattern: /\b(registration|processing|training|security|joining|application|verification|refundable)?\s*(fee|deposit|charge)\b[^.\n]{0,30}(₹|rs\.?|inr|\d)|\bpay\s*(₹|rs\.?|inr)?\s*[\d,]+|\b(deposit|transfer|send)\s*(₹|rs\.?|inr)?\s*[\d,]+/i,
    explanation: 'Genuine employers and banks never charge a fee or deposit to give you a job, prize or account service. A money ask up front is the clearest scam signal.',
  },
  {
    id: 'account-threat',
    title: 'Threatens account block or legal action',
    severity: 'high', points: 22,
    pattern: /\b(account|card|sim|kyc|pan|aadhaar)\b[^.\n]{0,40}\b(blocked|suspended|deactivated|closed|frozen|expired|will be (blocked|closed|suspended))\b|\blegal action\b|\bpolice (complaint|case)\b/i,
    explanation: 'Scammers create fear of an account block or legal trouble so you act before thinking. Real banks give notice through official channels, not threats in a message.',
  },
  {
    id: 'urgency',
    title: 'Creates artificial urgency',
    severity: 'high', points: 16,
    pattern: /\b(urgent|immediately|act now|last chance|hurry|limited (time|seats|offer)|expires? (today|in \d+ (hours|minutes))|within \d+ (hours|minutes)|today only|offer ends)\b/i,
    explanation: 'A deadline of minutes or hours is designed to stop you from verifying. Genuine offers survive a phone call to the official number.',
  },
  {
    id: 'whatsapp-telegram-redirect',
    title: 'Redirects to WhatsApp or Telegram',
    severity: 'high', points: 20,
    pattern: /\b(whatsapp|telegram)\b[^.\n]{0,50}(\+?\d[\d\s-]{7,}|join|message|contact|chat|channel|group)|\b(join|message|contact|chat)\b[^.\n]{0,30}\b(whatsapp|telegram)\b/i,
    explanation: 'Moving you to WhatsApp or Telegram takes the conversation off record, where there is no reporting, no verification and no paper trail.',
  },
  {
    id: 'off-platform-registration',
    title: 'Off-platform registration required',
    severity: 'high', points: 20,
    pattern: /\b(register|sign ?up|create (an )?account|download (the|our) app)\b[^.\n]{0,60}\b(to (apply|be considered|continue|proceed|get (the )?job)|on (the|our) (app|website|portal|link))\b|\bapply (only )?(through|via|on)\b[^.\n]{0,30}\b(app|link|website)\b/i,
    explanation: 'Fake hiring funnels push you to register on an unknown app or site to harvest your data or charge you later. Apply only on the company\'s official careers page.',
  },
  {
    id: 'too-good-salary',
    title: 'Unrealistic salary or earnings',
    severity: 'high', points: 20,
    pattern: /(\$\s?\d{2,4}\s?(\/|per)\s?(hr|hour))|(earn|salary|income|package)[^.\n]{0,40}(₹|rs\.?)\s?[\d,]{5,}\s?(\/|per)\s?(week|day)|\b(₹|rs\.?)\s?[\d,]+\s?(\/|per)\s?(day|week)\b[^.\n]{0,40}\b(no experience|work from home|part.?time|simple|easy)\b|\bguaranteed (income|returns?|profit)\b/i,
    explanation: 'Pay far above market rate for little or no experience is bait. Real salaries are stated as CTC per year, not cash per week.',
  },
  {
    id: 'no-interview-selection',
    title: 'Selected without any interview',
    severity: 'high', points: 18,
    pattern: /\b(selected|shortlisted|hired)\b[^.\n]{0,40}\b(without (an )?interview|directly|based on (your )?resume only)\b|\bno interview (required|needed)\b|\b100% (placement|job guarantee)\b|\bguaranteed job\b/i,
    explanation: 'No genuine company selects you without an interview or assessment. "Direct selection" messages almost always lead to a fee demand.',
  },
  {
    id: 'prize-lottery',
    title: 'Prize, lottery or lucky-draw bait',
    severity: 'high', points: 22,
    pattern: /\b(won|winner|winning)\b[^.\n]{0,40}\b(lottery|prize|draw|crore|lakh|iphone|car)\b|\bclaim your (prize|reward|gift)\b|\blucky draw\b|\bkbc\b[^.\n]{0,30}\b(winner|prize|lottery)\b/i,
    explanation: 'You cannot win a lottery you never entered. Prize messages exist to collect a "processing fee" or your bank details.',
  },
  {
    id: 'document-harvest',
    title: 'Asks for identity documents up front',
    severity: 'medium', points: 14,
    pattern: /\b(send|share|upload|submit)\b[^.\n]{0,40}\b(aadhaar|aadhar|pan card|passport|voter id|bank passbook|signed (blank )?cheque)\b/i,
    explanation: 'Identity documents are collected after a formal offer, through official channels. Sending them to an unknown number enables identity theft and fake accounts in your name.',
  },
  {
    id: 'generic-greeting',
    title: 'Generic greeting, no personal details',
    severity: 'low', points: 7,
    pattern: /\bdear (candidate|customer|user|applicant|sir\/madam|friend)\b/i,
    explanation: 'Real organisations that hold your account or application address you by name. "Dear Candidate/Customer" suggests a mass-sent message.',
  },
  {
    id: 'investment-scam',
    title: 'Guaranteed investment returns',
    severity: 'high', points: 20,
    pattern: /\b(double your money|guaranteed returns?|risk.?free (investment|profit)|crypto (profit|investment) guaranteed|\d+% (daily|weekly|monthly) (return|profit))\b/i,
    explanation: 'No legitimate investment guarantees returns, let alone doubling money. This is the standard opening of investment fraud.',
  },
  {
    id: 'secrecy-pressure',
    title: 'Asks you to keep it secret',
    severity: 'medium', points: 12,
    pattern: /\b(do ?n[o\']t (tell|inform|share with) (anyone|your family|the bank)|keep (this|it) (secret|confidential)|don\'t disconnect (the )?call)\b/i,
    explanation: 'Isolation is a pressure tactic: if you cannot check with family or the bank, you cannot discover the fraud in time.',
  },
];

function urlFlags(text) {
  const flags = [];
  const urls = extractUrls(text);

  for (const url of urls) {
    const host = hostnameOf(url);
    const idx = text.toLowerCase().indexOf(url.toLowerCase());
    const evidence = snippet(text, Math.max(idx, 0), url.length);

    if (SHORTENERS.some((s) => host === s || host.endsWith(`.${s}`))) {
      flags.push({
        id: 'url-shortener', title: 'Shortened link hides the real destination',
        severity: 'high', points: 18, evidence,
        explanation: `The link uses ${host}, so you cannot see where it really goes. Banks and employers send full official links, never shorteners.`,
      });
      continue;
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      flags.push({
        id: 'ip-url', title: 'Link points to a raw IP address',
        severity: 'critical', points: 28, evidence,
        explanation: 'Legitimate services use domain names. A raw IP address link is used to dodge domain blocklists.',
      });
      continue;
    }

    if (host.includes('xn--')) {
      flags.push({
        id: 'punycode', title: 'Lookalike characters in the domain (punycode)',
        severity: 'critical', points: 28, evidence,
        explanation: 'The domain uses encoded lookalike characters to imitate a trusted brand name in your browser bar.',
      });
      continue;
    }

    // Typosquatting: brand appears in host but host is not the official domain,
    // or the registrable label is 1-2 edits away from a brand name.
    const labels = host.split('.');
    const registrable = labels.slice(-2).join('.');
    let typosquat = null;
    for (const [brand, officials] of Object.entries(OFFICIAL_DOMAINS)) {
      if (officials.some((o) => host === o || host.endsWith(`.${o}`))) { typosquat = null; break; }
      const label = labels[labels.length - 2] || '';
      const squashed = label.replace(/[-_]/g, '');
      if (host.includes(brand) || (squashed.length >= 4 && levenshtein(squashed, brand) <= 2 && squashed !== brand)) {
        typosquat = { brand, officials };
      }
    }
    if (typosquat) {
      flags.push({
        id: 'typosquatting', title: `Lookalike domain imitating ${typosquat.brand}`,
        severity: 'critical', points: 32, evidence,
        explanation: `"${host}" is not the official ${typosquat.officials.join(' / ')} domain. Scammers register near-identical spellings to steal logins and payments.`,
      });
      continue;
    }

    const tld = `.${labels[labels.length - 1]}`;
    if (SUSPICIOUS_TLDS.includes(tld)) {
      flags.push({
        id: 'suspicious-tld', title: `Unusual domain extension (${tld})`,
        severity: 'medium', points: 12, evidence,
        explanation: `Cheap extensions like ${tld} are heavily used for throwaway scam sites because they cost almost nothing to register.`,
      });
    }

    if (/^http:\/\//i.test(url) && /(login|verify|bank|kyc|pay|account)/i.test(url)) {
      flags.push({
        id: 'insecure-login', title: 'Login/payment page without HTTPS',
        severity: 'high', points: 18, evidence,
        explanation: 'A page asking for login or payment over plain HTTP is not run by any real bank or employer.',
      });
    }

    if (registrable && labels.length >= 4 && /(login|secure|verify|account|bank)/i.test(labels[0])) {
      flags.push({
        id: 'subdomain-trick', title: 'Trust words buried in a subdomain',
        severity: 'medium', points: 12, evidence,
        explanation: `"${labels[0]}" is only a subdomain of ${registrable}. The real owner is ${registrable}, not the brand named at the front.`,
      });
    }
  }
  return flags;
}

const POSITIVE_RULES = [
  {
    id: 'official-domain', points: -14,
    test: (text) => extractUrls(text).some((u) => {
      const host = hostnameOf(u);
      return Object.values(OFFICIAL_DOMAINS).flat().some((o) => host === o || host.endsWith(`.${o}`));
    }),
    label: 'Links point to a known official domain',
  },
  {
    id: 'no-fee-stated', points: -10,
    pattern: /\b(no (fee|charge|payment)|free of (cost|charge)|we never (ask|charge))\b/i,
    label: 'Explicitly states no fee is charged',
  },
  {
    id: 'structured-interview', points: -8,
    pattern: /\b(interview (is )?(scheduled|on)|assessment (link|round)|panel interview|technical round|hr round)\b/i,
    label: 'Describes a structured interview/assessment process',
  },
  {
    id: 'named-sender', points: -6,
    pattern: /\b(regards|sincerely|thanks,?)\s*\n?\s*[A-Z][a-z]+ [A-Z][a-z]+\b/,
    label: 'Signed by a named person',
  },
];

function nextStepsFor(verdict, flags) {
  if (verdict === 'safe') {
    return [
      'No strong scam signals found, but still verify through the official website or app before sharing documents.',
      'Never share an OTP, PIN or password with anyone, even if the message looks genuine.',
    ];
  }
  const steps = [
    'Do not click any link in the message and do not reply.',
    'Verify independently: open the official app/website yourself, or call the number on the back of your card / official careers page.',
  ];
  if (flags.some((f) => f.id === 'money-fee-ask')) steps.push('Do not pay any fee or deposit. Genuine employers and banks never charge one.');
  if (flags.some((f) => f.id === 'otp-bank-ask')) steps.push('If you already shared an OTP or PIN, call your bank immediately and block the card/account.');
  steps.push('Report it: forward SMS to 1909, or report on cybercrime.gov.in / call 1930 for financial fraud.');
  steps.push('Block the sender and warn family members who may receive the same message.');
  return steps;
}

function analyzeText(rawText) {
  const text = String(rawText || '').trim();
  const flags = [];

  for (const rule of TEXT_RULES) {
    const match = text.match(rule.pattern);
    if (match) {
      flags.push({
        id: rule.id, title: rule.title, severity: rule.severity,
        points: rule.points, explanation: rule.explanation,
        evidence: snippet(text, match.index, match[0].length),
      });
    }
  }

  flags.push(...urlFlags(text));

  const positives = [];
  for (const rule of POSITIVE_RULES) {
    const hit = rule.pattern ? rule.pattern.test(text) : rule.test(text);
    if (hit) positives.push({ id: rule.id, label: rule.label, points: rule.points });
  }

  const rawScore = flags.reduce((sum, f) => sum + f.points, 0)
    + positives.reduce((sum, p) => sum + p.points, 0);
  const score = Math.max(0, Math.min(100, rawScore));
  const verdict = score >= 55 ? 'high-risk' : score >= 28 ? 'suspicious' : 'safe';
  const verdictLabel = verdict === 'high-risk' ? 'High Risk — Likely Scam'
    : verdict === 'suspicious' ? 'Suspicious — Verify Before Acting'
    : 'Looks Safe';

  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  flags.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity] || b.points - a.points);

  return {
    score, verdict, verdictLabel, flags, positives,
    nextSteps: nextStepsFor(verdict, flags),
    urlsChecked: extractUrls(text),
  };
}

module.exports = { analyzeText, extractUrls, hostnameOf, levenshtein };
