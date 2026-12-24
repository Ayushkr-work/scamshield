'use strict';

/**
 * Optional Gemini layer. The rule engine always runs; Gemini only adds a
 * plain-language explanation and a scam-type label. Any failure (no key,
 * timeout, bad JSON) falls back silently to rule-only output.
 */

async function geminiExplain(text, ruleResult) {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) return null;
  const model = process.env.GEMINI_MODEL || 'gemini-2.5-flash';

  const flagTitles = ruleResult.flags.map((f) => f.title).join('; ') || 'none';
  const prompt = [
    'You are a cybersecurity assistant helping an ordinary Indian user understand a suspicious message.',
    `A rule engine scored this message ${ruleResult.score}/100 (${ruleResult.verdictLabel}). Red flags found: ${flagTitles}.`,
    'Reply with ONLY valid JSON, no markdown, in this shape:',
    '{"scamType":"short label e.g. Fake job offer / Bank phishing / Genuine message","explanation":"2-3 sentences in very simple English explaining what this message is trying to do","advice":["one short action","one short action"]}',
    '',
    'Message:',
    '"""',
    text.slice(0, 4000),
    '"""',
  ].join('\n');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
      {
        method: 'POST',
        signal: controller.signal,
        headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { temperature: 0.2, maxOutputTokens: 500 },
        }),
      }
    );
    if (!res.ok) return null;
    const data = await res.json();
    const raw = data?.candidates?.[0]?.content?.parts?.map((p) => p.text).join('') || '';
    const jsonText = raw.replace(/```json|```/g, '').trim();
    const parsed = JSON.parse(jsonText);
    if (!parsed.explanation) return null;
    return {
      scamType: String(parsed.scamType || 'Unclassified'),
      explanation: String(parsed.explanation),
      advice: Array.isArray(parsed.advice) ? parsed.advice.map(String).slice(0, 4) : [],
      model,
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { geminiExplain };
