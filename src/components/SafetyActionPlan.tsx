import { ExternalLink, FileText, Landmark, LockKeyhole, ShieldAlert } from 'lucide-react'

export type RiskTone = 'low' | 'medium' | 'high'
export type SafetyActionContext = 'payment' | 'message' | 'link' | 'report'

export type SupportEntry = { name: string; kind: string; url: string }

// Provider-owned support pages only. Never derive a contact destination from
// suspicious content supplied by a user.
export const supportDirectory: SupportEntry[] = [
  { name: 'GCash', kind: 'Wallet support', url: 'https://help.gcash.com/hc/en-us/p/contact-us' },
  { name: 'Maya', kind: 'Wallet support', url: 'https://www.maya.ph/contact-us' },
  { name: 'BDO', kind: 'Bank consumer assistance', url: 'https://www.bdo.com.ph/consumer-assistance' },
  { name: 'BPI', kind: 'Bank contact centre', url: 'https://www.bpi.com.ph/about-bpi/contact-us' },
  { name: 'Metrobank', kind: 'Bank contact centre', url: 'https://www.metrobank.com.ph/contact-us' },
  { name: 'Globe', kind: 'Telco support', url: 'https://www.globe.com.ph/contact-us' },
  { name: 'Smart / TNT', kind: 'Telco support', url: 'https://smart.com.ph/Help/contact-support' },
  { name: 'DITO', kind: 'Telco support', url: 'https://dito.ph/help-center' },
]

const heading: Record<RiskTone, string> = {
  high: 'Act now to reduce harm',
  medium: 'Pause and verify safely',
  low: 'Keep verifying before you act',
}

const steps: Record<SafetyActionContext, string[]> = {
  payment: [
    'Stop the payment. Do not send money, approve a transfer, or share an OTP, PIN, password, or card detail.',
    'If you already sent money, secure the affected payment account through its official app or verified support page immediately.',
  ],
  message: [
    'Stop engaging with the message. Do not reply, click its links, call its number, or share an OTP, PIN, password, or card detail.',
    'If you shared account information, secure the affected account through its official app or verified support page immediately.',
  ],
  link: [
    'Do not open the link again, enter information, install an app, or approve a download from it.',
    'If you opened it or entered account information, secure the affected account through its official app or verified support page immediately.',
  ],
  report: [
    'Pause the transaction and do not use contact details supplied by the person, listing, or message you are checking.',
    'If you already paid or shared account information, secure the affected account through its official app or verified support page immediately.',
  ],
}

export function SafetyActionPlan({ tone, context }: { tone: RiskTone; context: SafetyActionContext }) {
  return <section className={`action-plan ${tone}`} aria-labelledby="action-plan-title">
    <div className="action-plan-heading"><ShieldAlert aria-hidden="true" /><div><p>Scam Action Plan</p><h3 id="action-plan-title">{heading[tone]}</h3></div></div>
    <ol>
      {steps[context].map(step => <li key={step}>{step}</li>)}
      <li>Save screenshots, the message or URL, account name, transaction reference, amount, and time. Never share an OTP or password as evidence.</li>
      <li>Contact the provider only through the verified directory below. Check the address bar before entering account information.</li>
    </ol>
    <div className="action-plan-actions"><a className="secondary-action" href="#/recovery"><ShieldAlert size={17} /> I already sent money or shared an OTP</a><a className="secondary-action" href="#/vault"><LockKeyhole size={17} /> Preserve private evidence</a><a className="secondary-action" href="#/report"><FileText size={17} /> Report incident</a><a className="secondary-action" href="https://cicc.gov.ph/report/" target="_blank" rel="noopener noreferrer"><Landmark size={17} /> Official CICC report <ExternalLink size={14} /></a></div>
    <details className="official-directory"><summary>Open verified official support directory</summary><p>These links go only to provider-owned support pages, not contacts from the suspicious content.</p><div className="support-directory-grid">{supportDirectory.map(entry => <a key={entry.name} href={entry.url} target="_blank" rel="noopener noreferrer"><span><b>{entry.name}</b><small>{entry.kind}</small></span><ExternalLink size={16} aria-hidden="true" /></a>)}</div><small className="directory-reviewed">Directory links reviewed 19 November 2026. Use the official page for current support channels.</small></details>
  </section>
}
