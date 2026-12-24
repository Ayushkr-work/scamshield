import { useEffect, useMemo, useState } from 'react';

const FALLBACK_SAMPLES = [
  {
    id: 'fake-job',
    label: 'Fake job offer with fee',
    text: 'Dear Candidate, Congratulations! You are selected for Software Engineer at Amazon with salary $200/hr work from home, no interview required. To confirm your joining, pay refundable security deposit of Rs 2,499 and register on our app within 2 hours. Message on WhatsApp +91 98765 43210 to proceed. Apply here: bit.ly/amazon-jobs-apply',
  },
  {
    id: 'bank-phishing',
    label: 'Bank phishing SMS',
    text: 'Dear Customer, your HDFC account will be blocked today due to incomplete KYC. Update immediately at http://hdfcbank-kyc-verify.xyz/login and share the OTP sent to your mobile to verify your account. Do not tell anyone. - HDFC Bank',
  },
  {
    id: 'genuine-interview',
    label: 'Genuine interview invite',
    text: 'Hi Ayush,\n\nThank you for applying for the Associate Software Engineer role. Your technical interview is scheduled on Tuesday at 11:00 AM IST with our engineering panel. The meeting link and role details are on our careers page: https://www.linkedin.com/jobs\n\nPlease keep your resume ready. We never ask for any fee or payment at any stage of hiring.\n\nRegards,\nPriya Sharma\nTalent Acquisition',
  },
];

const RED_FLAG_GUIDE = [
  { title: 'Money asked up front', body: 'Registration fee, security deposit, training charge — genuine employers and banks never charge to give you a job or a service.' },
  { title: 'OTP, PIN or password request', body: 'No bank or company needs your OTP, UPI PIN or CVV. Sharing it hands over your account.' },
  { title: 'Lookalike links', body: 'naukrii-jobs.com is not naukri.com. Scammers register near-identical spellings and cheap extensions like .xyz.' },
  { title: 'Artificial urgency', body: '"Within 2 hours", "account will be blocked today" — pressure exists so you cannot stop and verify.' },
  { title: 'WhatsApp / Telegram redirect', body: 'Moving off the official platform removes reporting, records and every safety check.' },
  { title: 'Too-good pay', body: 'Huge salary, no experience, no interview. Real pay is stated as yearly CTC after a real selection process.' },
];

function ShieldIcon({ size = 26 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M12 2l8 3v6c0 5-3.4 9.4-8 11-4.6-1.6-8-6-8-11V5l8-3z" fill="rgba(139,92,246,.18)" stroke="#8B5CF6" strokeWidth="1.6" />
      <path d="M8.5 12.2l2.4 2.4 4.6-4.9" stroke="#EC4899" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function ScoreGauge({ score, verdict }) {
  const color = verdict === 'high-risk' ? '#FB7185' : verdict === 'suspicious' ? '#FBBF24' : '#4ADE80';
  const r = 52;
  const circumference = 2 * Math.PI * r;
  const filled = (score / 100) * circumference;
  return (
    <div className="gauge">
      <svg width="132" height="132" viewBox="0 0 132 132">
        <circle cx="66" cy="66" r={r} fill="none" stroke="#3B2668" strokeWidth="11" />
        <circle
          cx="66" cy="66" r={r} fill="none" stroke={color} strokeWidth="11" strokeLinecap="round"
          strokeDasharray={`${filled} ${circumference}`}
          transform="rotate(-90 66 66)"
          style={{ transition: 'stroke-dasharray .7s ease' }}
        />
      </svg>
      <div className="gauge-center">
        <span className="gauge-score" style={{ color }}>{score}</span>
        <span className="gauge-label">risk / 100</span>
      </div>
    </div>
  );
}

export default function App() {
  const [text, setText] = useState('');
  const [samples, setSamples] = useState(FALLBACK_SAMPLES);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [history, setHistory] = useState(() => {
    try { return JSON.parse(localStorage.getItem('scamshield-history') || '[]'); } catch { return []; }
  });

  useEffect(() => {
    fetch('/api/samples')
      .then((r) => r.json())
      .then((d) => { if (d.samples?.length) setSamples(d.samples); })
      .catch(() => {});
  }, []);

  const stats = useMemo(() => ({
    total: history.length,
    high: history.filter((h) => h.verdict === 'high-risk').length,
    suspicious: history.filter((h) => h.verdict === 'suspicious').length,
    safe: history.filter((h) => h.verdict === 'safe').length,
  }), [history]);

  async function analyze(input) {
    const value = (input ?? text).trim();
    if (value.length < 10) {
      setError('Paste a message first — at least a short SMS or email.');
      return;
    }
    setLoading(true);
    setError('');
    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: value }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Analysis failed');
      setResult(data);
      const entry = {
        id: Date.now(),
        preview: value.slice(0, 90),
        score: data.score,
        verdict: data.verdict,
        at: new Date().toLocaleString('en-IN'),
      };
      setHistory((prev) => {
        const next = [entry, ...prev].slice(0, 30);
        localStorage.setItem('scamshield-history', JSON.stringify(next));
        return next;
      });
    } catch (e) {
      setError(e.message || 'Could not reach the analyzer. Is the backend running?');
    } finally {
      setLoading(false);
    }
  }

  function loadSample(sample) {
    setText(sample.text);
    setResult(null);
    analyze(sample.text);
  }

  return (
    <div className="page">
      <header className="nav">
        <div className="brand"><ShieldIcon /><span>Scam<strong>Shield</strong></span></div>
        <nav>
          <a href="#analyzer">Check a message</a>
          <a href="#how">How it works</a>
          <a href="#flags">Red flags</a>
          <a href="#history">History</a>
        </nav>
      </header>

      <section className="hero">
        <p className="eyebrow">Cybersecurity for everyday messages</p>
        <h1>Before you click, pay or share —<br /><span className="accent">check the message.</span></h1>
        <p className="hero-sub">
          Paste any SMS, WhatsApp message, email or job offer. ScamShield scans it for phishing links,
          fake-job funnels and fraud pressure tactics, scores the risk, and explains every red flag in simple words.
        </p>
        <div className="hero-points">
          <span>13 fraud patterns</span><span>Lookalike-domain detection</span><span>AI explanation</span><span>Nothing stored on a server</span>
        </div>
      </section>

      <main id="analyzer" className="analyzer card">
        <div className="samples">
          <span>Try a demo:</span>
          {samples.map((s) => (
            <button key={s.id} type="button" className="chip" onClick={() => loadSample(s)}>{s.label}</button>
          ))}
        </div>
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Paste the suspicious message, email, SMS or link here…"
          rows={7}
          maxLength={10000}
        />
        <div className="analyzer-actions">
          <span className="char-count">{text.length} / 10,000</span>
          <button type="button" className="primary" disabled={loading} onClick={() => analyze()}>
            {loading ? 'Analyzing…' : 'Analyze message'}
          </button>
        </div>
        {error && <p className="error">{error}</p>}

        {result && (
          <section className={`result verdict-${result.verdict}`}>
            <div className="result-head">
              <ScoreGauge score={result.score} verdict={result.verdict} />
              <div>
                <h2>{result.verdictLabel}</h2>
                {result.ai?.scamType && <p className="scam-type">Type: {result.ai.scamType}</p>}
                <p className="result-meta">
                  {result.flags.length} red flag{result.flags.length === 1 ? '' : 's'} found
                  {result.urlsChecked?.length ? ` · ${result.urlsChecked.length} link(s) checked` : ''}
                  {result.aiUsed ? ' · AI explanation on' : ' · rule engine only'}
                </p>
                {result.ai?.explanation && <p className="ai-explanation">{result.ai.explanation}</p>}
              </div>
            </div>

            {result.flags.length > 0 && (
              <div className="flag-list">
                {result.flags.map((f) => (
                  <article key={f.id + f.evidence} className={`flag severity-${f.severity}`}>
                    <div className="flag-head">
                      <h3>{f.title}</h3>
                      <span className="severity">{f.severity}</span>
                    </div>
                    <p>{f.explanation}</p>
                    <blockquote>{f.evidence}</blockquote>
                  </article>
                ))}
              </div>
            )}

            {result.positives?.length > 0 && (
              <div className="positives">
                <h3>Good signs</h3>
                <ul>{result.positives.map((p) => <li key={p.id}>{p.label}</li>)}</ul>
              </div>
            )}

            <div className="next-steps">
              <h3>What to do next</h3>
              <ol>{result.nextSteps.map((s) => <li key={s}>{s}</li>)}</ol>
            </div>
          </section>
        )}
      </main>

      <section id="how" className="section">
        <h2>How it works</h2>
        <div className="steps">
          <article><span>1</span><h3>Paste the message</h3><p>SMS, WhatsApp forward, email, job offer or a bare link — anything you received.</p></article>
          <article><span>2</span><h3>Rule engine scans</h3><p>13 cybersecurity checks: fee and OTP asks, urgency pressure, shorteners, lookalike domains, suspicious extensions.</p></article>
          <article><span>3</span><h3>AI explains</h3><p>Gemini classifies the scam type and explains the trick in simple words, with safe next steps.</p></article>
        </div>
      </section>

      <section id="flags" className="section">
        <h2>Red flags every Indian phone user should know</h2>
        <div className="guide-grid">
          {RED_FLAG_GUIDE.map((g) => (
            <article key={g.title} className="card guide-card"><h3>{g.title}</h3><p>{g.body}</p></article>
          ))}
        </div>
      </section>

      <section id="history" className="section">
        <h2>Your checks</h2>
        <div className="stats">
          <div className="card stat"><strong>{stats.total}</strong><span>messages checked</span></div>
          <div className="card stat danger"><strong>{stats.high}</strong><span>high risk</span></div>
          <div className="card stat warn"><strong>{stats.suspicious}</strong><span>suspicious</span></div>
          <div className="card stat ok"><strong>{stats.safe}</strong><span>looked safe</span></div>
        </div>
        {history.length === 0 ? (
          <p className="muted">No checks yet. History stays in your browser only.</p>
        ) : (
          <ul className="history-list">
            {history.map((h) => (
              <li key={h.id} className={`history-item verdict-${h.verdict}`}>
                <span className="history-score">{h.score}</span>
                <span className="history-preview">{h.preview}</span>
                <span className="history-at">{h.at}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <footer>
        <div className="brand"><ShieldIcon size={20} /><span>Scam<strong>Shield</strong></span></div>
        <p>Built by Ayush Kumar. Report financial fraud at cybercrime.gov.in or call 1930.</p>
      </footer>
    </div>
  );
}
