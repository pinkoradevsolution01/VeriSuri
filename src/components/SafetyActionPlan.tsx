import { ExternalLink, FileText, Landmark, LockKeyhole, ShieldAlert } from 'lucide-react'

export type RiskTone = 'low' | 'medium' | 'high'
export type SafetyActionContext = 'payment' | 'message' | 'link' | 'report'

export type SupportEntry = { name: string; category: 'Wallets & banks' | 'Telcos' | 'Delivery' | 'Government' | 'Social platforms'; kind: string; url: string }

// Provider-owned support pages only. Never derive a contact destination from
// suspicious content supplied by a user.
export const supportDirectory: SupportEntry[] = [
  { name: 'GCash', category: 'Wallets & banks', kind: 'Official help centre', url: 'https://help.gcash.com/hc/en-us/p/contact-us' },
  { name: 'Maya', category: 'Wallets & banks', kind: 'Official help centre', url: 'https://www.maya.ph/contact-us' },
  { name: 'BDO', category: 'Wallets & banks', kind: 'Consumer assistance', url: 'https://www.bdo.com.ph/consumer-assistance' },
  { name: 'BPI', category: 'Wallets & banks', kind: 'Official contact centre', url: 'https://www.bpi.com.ph/about-bpi/contact-us' },
  { name: 'Metrobank', category: 'Wallets & banks', kind: 'Official contact centre', url: 'https://www.metrobank.com.ph/contact-us' },
  { name: 'UnionBank', category: 'Wallets & banks', kind: 'Official website', url: 'https://www.unionbankph.com/' },
  { name: 'Security Bank', category: 'Wallets & banks', kind: 'Official website', url: 'https://www.securitybank.com/' },
  { name: 'LANDBANK', category: 'Wallets & banks', kind: 'Official website', url: 'https://www.landbank.com/' },
  { name: 'GoTyme Bank', category: 'Wallets & banks', kind: 'Official website', url: 'https://www.gotyme.com.ph/' },
  { name: 'Globe', category: 'Telcos', kind: 'Official support', url: 'https://www.globe.com.ph/contact-us' },
  { name: 'Smart / TNT', category: 'Telcos', kind: 'Official support', url: 'https://smart.com.ph/Help/contact-support' },
  { name: 'DITO', category: 'Telcos', kind: 'Official help centre', url: 'https://dito.ph/help-center' },
  { name: 'Lalamove', category: 'Delivery', kind: 'Official Philippines contact', url: 'https://www.lalamove.com/en-ph/contact' },
  { name: 'J&T Express', category: 'Delivery', kind: 'Official Philippines website', url: 'https://www.jtexpress.ph/' },
  { name: 'CICC', category: 'Government', kind: 'Official online-scam report', url: 'https://cicc.gov.ph/report/' },
  { name: 'BSP verifier', category: 'Government', kind: 'Verify a financial institution', url: 'https://www.bsp.gov.ph/SitePages/FinancialStability/BSPVerifier.aspx' },
  { name: 'Facebook', category: 'Social platforms', kind: 'Official Help Centre', url: 'https://www.facebook.com/help/' },
  { name: 'Instagram', category: 'Social platforms', kind: 'Official Help Centre', url: 'https://help.instagram.com/' },
  { name: 'TikTok', category: 'Social platforms', kind: 'Official Safety Centre', url: 'https://support.tiktok.com/en/safety-hc' },
  { name: 'Viber', category: 'Social platforms', kind: 'Official Help Centre', url: 'https://help.viber.com/' },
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
    <details className="official-directory"><summary>Open verified official support directory</summary><p>These links go only to official provider, government, delivery, or platform pages—not contacts supplied by suspicious content.</p><div className="support-directory-grid">{supportDirectory.map(entry => <a key={entry.name} href={entry.url} target="_blank" rel="noopener noreferrer"><span><b>{entry.name}</b><small>{entry.category} · {entry.kind}</small></span><ExternalLink size={16} aria-hidden="true" /></a>)}</div><small className="directory-reviewed">Use the official page to confirm current channels before sharing account information.</small></details>
  </section>
}
