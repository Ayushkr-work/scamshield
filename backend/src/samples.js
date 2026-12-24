'use strict';

const SAMPLES = [
  {
    id: 'fake-job',
    label: 'Fake job offer with fee',
    text: `Dear Candidate, Congratulations! You are selected for Software Engineer at Amazon with salary $200/hr work from home, no interview required. To confirm your joining, pay refundable security deposit of Rs 2,499 and register on our app within 2 hours. Message on WhatsApp +91 98765 43210 to proceed. Apply here: bit.ly/amazon-jobs-apply`,
  },
  {
    id: 'bank-phishing',
    label: 'Bank phishing SMS',
    text: `Dear Customer, your HDFC account will be blocked today due to incomplete KYC. Update immediately at http://hdfcbank-kyc-verify.xyz/login and share the OTP sent to your mobile to verify your account. Do not tell anyone. - HDFC Bank`,
  },
  {
    id: 'genuine-interview',
    label: 'Genuine interview invite',
    text: `Hi Ayush,

Thank you for applying for the Associate Software Engineer role. Your technical interview is scheduled on Tuesday at 11:00 AM IST with our engineering panel. The meeting link and role details are on our careers page: https://www.linkedin.com/jobs

Please keep your resume ready. We never ask for any fee or payment at any stage of hiring.

Regards,
Priya Sharma
Talent Acquisition`,
  },
];

module.exports = { SAMPLES };
