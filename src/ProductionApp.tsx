import { lazy, Suspense, type CSSProperties, type PointerEvent as ReactPointerEvent, useEffect, useLayoutEffect, useState } from 'react'
import { scrollToTop } from './lib/browser'
import { SafetyActionPlan } from './components/SafetyActionPlan'
import { AssessmentExplainability } from './components/AssessmentExplainability'
import { IncidentRecovery } from './components/IncidentRecovery'
import { ModeratedAlertPanel } from './components/ModeratedAlertPanel'
import { ScreeningEvidence } from './components/ScreeningEvidence'
import { EvidenceVault } from './components/EvidenceVault'
import { VerifiedAlertsPreview } from './components/VerifiedAlertsPreview'
import { AccessibilityControls } from './components/AccessibilityControls'
import './threat-feeds.css'
import './recommendations.css'
import './action-plan.css'
import './explainability.css'
import './reporting.css'
import './recovery.css'
import './moderated-alerts.css'
import './recovery-strip.css'
import './alerts-metadata.css'
import './screening-evidence.css'
import './vault.css'
import './alerts-preview.css'
import './account-security.css'
import './my-reports.css'
import './notifications.css'
import './accessibility.css'
import { ArrowDown, Bell, BrainCircuit, ChevronRight, ClipboardList, Database, Flag, Home as HomeIcon, Link2, Menu, MessageSquareText, Search, ShieldCheck, TriangleAlert, Users, X } from 'lucide-react'
import { analyzeFeature, getAlerts, getContributors, type Alert, type Assessment, type Contributor } from './lib/api'
import { chooseSubscriptionPlan, getModeratorQueue, getMyReports, getProfileCodename, getReadAlertIds, isSupabaseConfigured, markAlertsRead, requestDataDeletion, reviewScamReport, sendMagicLink, setProfileCodename, setReportContributorVisibility, signInWithProvider, signOut, submitScamReport, supabase, type ModerationReport, type MyReport, type ReportEntityType, type SubscriptionPlan, type SubscriptionState } from './lib/supabase'

type View = 'overview' | 'home' | 'pay' | 'message' | 'link' | 'reports' | 'report' | 'my-reports' | 'contributors' | 'recovery' | 'vault' | 'alerts' | 'moderation' | 'privacy' | 'security'
const views = new Set<View>(['overview', 'home', 'pay', 'message', 'link', 'reports', 'report', 'my-reports', 'contributors', 'recovery', 'vault', 'alerts', 'moderation', 'privacy', 'security'])
const PRIVACY_NOTICE_VERSION = '2026-11-19'
const fromHash = (): View => { const value = window.location.hash.replace(/^#\/?/, '') as View; return views.has(value) ? value : 'overview' }
const samples: Record<'pay' | 'message' | 'link' | 'reports', string> = {
  pay: '0917 123 4567', message: 'Urgent: your account will be suspended. Verify now through the link below.', link: 'https://gcash-verify-ph.com/account', reports: '0917 123 4567',
}
const freeSubscription: SubscriptionState = { subscription_plan: 'free', subscription_status: 'active', pending_plan: null }
const AccountSecurity = lazy(() => import('./components/AccountSecurity').then(module => ({ default: module.AccountSecurity })))

function followBackgroundElectricity(event: ReactPointerEvent<HTMLDivElement>) {
  if (event.pointerType !== 'mouse') return
  const shell = event.currentTarget
  const target = event.target as HTMLElement
  if (target.closest('button, a, input, textarea, select, summary, header, [role="dialog"]')) {
    shell.classList.remove('electric-active')
    return
  }
  shell.style.setProperty('--electric-x', `${event.clientX}px`)
  shell.style.setProperty('--electric-y', `${event.clientY}px`)
  shell.classList.add('electric-active')
}

function useAppScrollReveals(view: View) {
  useLayoutEffect(() => {
    const root = document.getElementById('main-content')
    if (!root) return
    const selector = '.hero,.feature-card,.recovery-strip,.report-strip,.tool-heading,.check-panel,.result-card,.recommendation-card,.signal-list,.screening-evidence,.explainability-card,.action-plan,.alert-item,.moderated-alert-panel,.recovery-hero,.recovery-card,.vault-card,.privacy-card,.account-security-card,.plan-card,.contributors-intro,.contributor-card'
    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    let sequence = 0
    const reveal = (element: HTMLElement) => {
      if (element.closest('.saas-overview')) return
      if (element.classList.contains('app-reveal')) {
        if (reduceMotion) element.classList.add('app-reveal-visible')
        else observer?.observe(element)
        return
      }
      element.classList.add('app-reveal')
      element.style.setProperty('--app-reveal-delay', `${Math.min(sequence++ % 4, 3) * 120}ms`)
      if (reduceMotion) element.classList.add('app-reveal-visible')
      else observer?.observe(element)
    }
    const observer = reduceMotion || !('IntersectionObserver' in window) ? null : new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (!entry.isIntersecting) return
        entry.target.classList.add('app-reveal-visible')
        observer?.unobserve(entry.target)
      })
    }, { threshold: 0.16, rootMargin: '0px 0px -8% 0px' })
    const discover = (scope: ParentNode) => scope.querySelectorAll<HTMLElement>(selector).forEach(reveal)
    discover(root)
    if (!observer) root.querySelectorAll<HTMLElement>('.app-reveal').forEach(element => element.classList.add('app-reveal-visible'))
    const mutationObserver = new MutationObserver(records => records.forEach(record => record.addedNodes.forEach(node => {
      if (!(node instanceof HTMLElement)) return
      if (node.matches(selector)) reveal(node)
      discover(node)
    })))
    mutationObserver.observe(root, { childList: true, subtree: true })
    return () => { observer?.disconnect(); mutationObserver.disconnect() }
  }, [view])
}

function SaasOverview({ navigate, member, userEmail, subscription, choosePlan, planNotice }: { navigate: (view: View) => void; member: () => void; userEmail: string | null; subscription: SubscriptionState; choosePlan: (plan: SubscriptionPlan) => void; planNotice: string }) {
  const isCurrent = (plan: SubscriptionPlan) => subscription.subscription_plan === plan && subscription.subscription_status === 'active'
  useEffect(() => {
    const items = Array.from(document.querySelectorAll<HTMLElement>('.saas-reveal'))
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) { items.forEach(item => item.classList.add('is-visible')); return }
    const observer = new IntersectionObserver(entries => entries.forEach(entry => { if (entry.isIntersecting) { entry.target.classList.add('is-visible'); observer.unobserve(entry.target) } }), { threshold: 0.18, rootMargin: '0px 0px -10% 0px' })
    items.forEach(item => observer.observe(item))
    return () => observer.disconnect()
  }, [])
  const followTilePointer = (event: ReactPointerEvent<HTMLElement>) => {
    const bounds = event.currentTarget.getBoundingClientRect()
    event.currentTarget.style.setProperty('--pointer-x', `${((event.clientX - bounds.left) / bounds.width) * 100}%`)
    event.currentTarget.style.setProperty('--pointer-y', `${((event.clientY - bounds.top) / bounds.height) * 100}%`)
  }
  const features = [
    ['Message intelligence', 'Highlights urgency, OTP requests, payment pressure, and other scam signals.', MessageSquareText],
    ['Link intelligence', 'Checks normalized links against reputation sources and VeriSuri safety rules.', Link2],
    ['Before You Pay', 'Reviews payment identifiers and moderated community-report matches before a transfer.', ShieldCheck],
    ['Action plans', 'Provides clear next steps, verified support paths, and incident recovery guidance.', ClipboardList],
    ['Community reporting', 'Captures structured scam reports for privacy-aware moderator review.', Flag],
    ['Safety alerts', 'Publishes reviewed advisories with official sources and practical protection steps.', Bell],
  ] as const
  const useCases = ['Payment requests', 'Online selling', 'Job and loan offers', 'Social-media messages', 'Family scam support', 'Marketplace transactions']
  return <main className="saas-overview">
    <section className="saas-hero saas-reveal">
      <div className="saas-hero-copy"><p className="eyebrow">Philippine anti-scam protection</p><h1>Verify before you <span>send, click, or share.</span></h1><p>VeriSuri helps you pause, understand suspicious activity, and take a safer next step before a scam becomes a loss.</p><ul className="hero-checks"><li><ShieldCheck /> Detect scam warning signs</li><li><ShieldCheck /> Check payment requests and links</li><li><ShieldCheck /> Follow verified recovery guidance</li></ul><div className="saas-actions"><button className="primary-action" onClick={member}>{userEmail ? 'Manage your membership' : 'Start free'} <ChevronRight size={18} /></button><button className="secondary-action" onClick={() => navigate('link')}>Try a safety check</button></div></div>
      <div className="saas-hero-panel" aria-label="VeriSuri protection preview"><div className="saas-orb orb-one" /><div className="saas-orb orb-two" /><div className="saas-panel-top"><span><ShieldCheck /> VeriSuri protection</span><small>Always verify independently</small></div><div className="saas-scan-card"><span className="scan-icon"><Link2 /></span><div><b>Suspicious link check</b><small>Signals, source matches, and an action plan</small></div><span className="scan-score">Check</span></div><div className="saas-scan-card"><span className="scan-icon"><MessageSquareText /></span><div><b>Message analysis</b><small>Plain-language safety guidance</small></div><span className="scan-score">Review</span></div><div className="saas-panel-footer"><span className="pulse-dot" /> Clear evidence. Safer decisions.</div></div>
    </section>

    <section className="saas-stats saas-reveal" aria-label="VeriSuri safety principles"><div><b>3</b><span>core safety checks</span></div><div><b>0</b><span>passwords or OTPs requested</span></div><div><b>100%</b><span>action-focused results</span></div><div><b>1</b><span>place to start safely</span></div></section>

    <section className="saas-section saas-problem saas-reveal"><div className="saas-section-copy"><p className="eyebrow">The problem</p><h2>Scams succeed in the seconds before people can verify.</h2><p>A rushed payment request, a convincing link, or a fake customer-service message can look legitimate at first glance. VeriSuri brings the key checks and official next steps into one clear experience.</p></div><div className="problem-list"><article onPointerMove={followTilePointer}><span>01</span><div><b>Pressure creates mistakes</b><p>Urgency, fear, and tempting offers are common scam tactics.</p></div></article><article onPointerMove={followTilePointer}><span>02</span><div><b>Messages can imitate trusted brands</b><p>A familiar name does not confirm that a link, account, or request is genuine.</p></div></article><article onPointerMove={followTilePointer}><span>03</span><div><b>People need the right next step</b><p>Clear official channels matter most when a transaction is at risk.</p></div></article></div></section>

    <section className="saas-section saas-reveal"><div className="saas-heading"><p className="eyebrow">Protection tools</p><h2>More than a warning screen.</h2><p>VeriSuri combines screening, explanation, community moderation, and response guidance for everyday digital safety.</p></div><div className="saas-feature-grid">{features.map(([title, copy, Icon]) => <article key={title} onPointerMove={followTilePointer}><span><Icon /></span><h3>{title}</h3><p>{copy}</p></article>)}</div></section>

    <section className="saas-section saas-steps saas-reveal"><div className="saas-heading"><p className="eyebrow">How it works</p><h2>Three careful steps.</h2></div><div className="saas-step-grid"><article onPointerMove={followTilePointer}><b>01</b><h3>Check</h3><p>Paste a suspicious message or link, or enter a payment identifier.</p></article><article onPointerMove={followTilePointer}><b>02</b><h3>Understand</h3><p>Review the signals, score, evidence sources, and recommendation.</p></article><article onPointerMove={followTilePointer}><b>03</b><h3>Act safely</h3><p>Verify through an official channel, save evidence, or report an incident.</p></article></div></section>

    <section className="saas-section saas-use-cases saas-reveal"><div className="saas-heading"><p className="eyebrow">Use cases</p><h2>Built for the moments when a quick check matters.</h2></div><div>{useCases.map((useCase, index) => <article key={useCase} onPointerMove={followTilePointer}><span>{String(index + 1).padStart(2, '0')}</span><b>{useCase}</b></article>)}</div></section>

    <section className="saas-demo saas-reveal"><div><p className="eyebrow">See it in action</p><h2>From uncertainty to a safer next step.</h2><p>Open a tool, submit a redacted message, link, or payment identifier, then review transparent signals and practical guidance.</p><button className="secondary-action" onClick={() => navigate('home')}>Open protection tools</button></div><div className="saas-demo-result"><p><ShieldCheck /> Safety assessment</p><ul><li><span>✓</span> Warning signs explained</li><li><span>✓</span> Official verification path</li><li><span>✓</span> Evidence and report options</li><li><span>!</span> Independent verification required</li></ul></div></section>

    <section className="saas-section saas-why saas-reveal"><div className="saas-heading"><p className="eyebrow">Why VeriSuri</p><h2>Designed for decisions, not just detection.</h2></div><div className="saas-compare" role="table" aria-label="VeriSuri comparison"><div role="row" className="compare-head"><b role="columnheader">Without a safety check</b><b role="columnheader">With VeriSuri</b></div><div role="row"><span role="cell">Unclear links and claims</span><span role="cell">Signals and evidence are explained</span></div><div role="row"><span role="cell">Unverified contact details</span><span role="cell">Verified official-channel paths</span></div><div role="row"><span role="cell">No clear recovery checklist</span><span role="cell">Guided incident-response actions</span></div><div role="row"><span role="cell">Scattered community information</span><span role="cell">Moderated reports and advisories</span></div></div></section>

    <section className="saas-section saas-pricing saas-reveal" aria-labelledby="saas-pricing-title"><div className="saas-heading"><p className="eyebrow">Simple pricing</p><h2 id="saas-pricing-title">Start protected. Upgrade when ready.</h2><p>Every account begins with a Free plan. Paid plans remain available after payment verification.</p></div><div className="saas-pricing-grid"><article className={isCurrent('free') ? 'current' : ''} onPointerMove={followTilePointer}><h3>Free</h3><strong>₱0<span>/month</span></strong><ul><li>Up to 15 URL scans daily</li><li>Core protection tools</li><li>Safety recommendations</li></ul><button className="secondary-action" onClick={() => userEmail ? choosePlan('free') : member()} disabled={isCurrent('free')}>{isCurrent('free') ? 'Free plan active' : 'Start Free'}</button></article><article className={isCurrent('pro') ? 'current featured' : 'featured'} onPointerMove={followTilePointer}><p className="pricing-badge">Popular</p><h3>Pro</h3><strong>₱79<span>/month</span></strong><ul><li>Up to 30 URL scans daily</li><li>Expanded scan allowance</li><li>Priority access when available</li></ul><button className="primary-action" onClick={() => userEmail ? choosePlan('pro') : member()} disabled={subscription.pending_plan === 'pro'}>{subscription.pending_plan === 'pro' ? 'Payment setup pending' : isCurrent('pro') ? 'Current plan' : 'Choose Pro'}</button></article><article className={isCurrent('premium') ? 'current' : ''} onPointerMove={followTilePointer}><h3>Premium</h3><strong>₱149<span>/month</span></strong><ul><li>Up to 100 URL scans daily</li><li>Highest scan allowance</li><li>Priority feature access</li></ul><button className="secondary-action" onClick={() => userEmail ? choosePlan('premium') : member()} disabled={subscription.pending_plan === 'premium'}>{subscription.pending_plan === 'premium' ? 'Payment setup pending' : isCurrent('premium') ? 'Current plan' : 'Choose Premium'}</button></article></div>{planNotice && <p className="plan-notice" role="status">{planNotice}</p>}</section>

    <section className="saas-section saas-faq saas-reveal"><div className="saas-heading"><p className="eyebrow">Frequently asked questions</p><h2>Clear answers before you begin.</h2></div><div><details><summary>Does VeriSuri guarantee that a link or payment is safe?</summary><p>No. VeriSuri helps identify risk signals and provides a safer verification path. Always verify independently through the provider&apos;s official app, website, or support channel.</p></details><details><summary>How does VeriSuri protect my information?</summary><p>VeriSuri is designed for redacted submissions, protected identifier matching, role-based access, and privacy-aware moderation workflows.</p></details><details><summary>What should I do after sending money or sharing an OTP?</summary><p>Open the incident-recovery flow immediately, secure the affected account through the official provider channel, save evidence, and submit a moderated report.</p></details><details><summary>Can I use VeriSuri on my phone?</summary><p>Yes. VeriSuri is a responsive installable PWA for modern mobile and desktop browsers.</p></details></div></section>

    <section className="saas-final-cta saas-reveal"><div><p className="eyebrow">Check before you act</p><h2>Pause the scam. Protect the next step.</h2><p>Use VeriSuri before you send money, follow a link, or share sensitive information.</p></div><div><button className="primary-action" onClick={member}>{userEmail ? 'Manage your membership' : 'Start free'} <ChevronRight size={18} /></button><button className="secondary-action" onClick={() => navigate('link')}>Try a safety check</button></div></section>
  </main>
}

// Preserve the existing route component name while using the complete SaaS overview layout.
// @ts-expect-error Function bindings are assignable at runtime; this retains the established route reference.
Overview = SaasOverview

function Brand() { return <span className="brand"><span className="brand-mark"><ShieldCheck size={24} /></span><span>Veri<span>Suri</span></span></span> }
function Score({ assessment, context }: { assessment: Assessment; context: 'pay' | 'message' | 'link' | 'reports' }) {
  const tone = assessment.level === 'high' ? 'high' : 'medium'
  return <>
    <section className={`result-card ${tone}`}>
      <div><span className={`evidence-confidence ${assessment.evidence_confidence}`}>{assessment.evidence_confidence === 'high' ? 'High-confidence evidence' : assessment.evidence_confidence === 'moderate' ? 'Moderate-confidence evidence' : 'Limited evidence — verification required'}</span><h2>{assessment.verdict}</h2><p>{assessment.summary}</p></div>
      <div className={`score-meter score-${tone}`} aria-label={`Risk score ${assessment.score} out of 100`}>
        <div className="score-ring" style={{ '--score': assessment.score } as CSSProperties & { '--score': number }}><b>{assessment.score}</b><small>/100</small></div>
        <span>Risk score</span>
      </div>
    </section>
    <section className={`recommendation-card ${tone}`} aria-label="Recommended next steps">
      <div><ShieldCheck /><div><p className="recommendation-kicker">Recommended next steps</p><h3>{assessment.recommendation_title}</h3></div></div>
      <ul>{assessment.recommendations.map(item => <li key={item}>{item}</li>)}</ul>
      <p className="assessment-disclaimer">Safety screening only — verify independently. A score is not a guarantee or an accusation.</p>
    </section>
    <p className="assessment-disclaimer required-verification">{assessment.verification_message}</p>
    <SafetyActionPlan tone={tone} context={context === 'pay' ? 'payment' : context === 'reports' ? 'report' : context} />
  </>
}

function Header({ view, navigate, userEmail, canModerate, openAuth, openSecurity }: { view: View; navigate: (view: View) => void; userEmail: string | null; canModerate: boolean; openAuth: () => void; openSecurity: () => void }) {
  const [accountOpen, setAccountOpen] = useState(false)
  const [unreadAlerts, setUnreadAlerts] = useState(0)
  const openSecurityPage = () => { setAccountOpen(false); openSecurity() }
  const signOut = () => { setAccountOpen(false); openAuth() }
  useEffect(() => {
    let cancelled = false
    const refresh = async () => {
      if (!userEmail) { if (!cancelled) setUnreadAlerts(0); return }
      try {
        const alerts = await getAlerts()
        const readIds = await getReadAlertIds(alerts.map(alert => alert.id))
        if (!cancelled) setUnreadAlerts(alerts.filter(alert => !readIds.includes(alert.id)).length)
      } catch { if (!cancelled) setUnreadAlerts(0) }
    }
    void refresh()
    const interval = window.setInterval(() => void refresh(), 60_000)
    window.addEventListener('verisuri:alerts-read', refresh)
    return () => { cancelled = true; window.clearInterval(interval); window.removeEventListener('verisuri:alerts-read', refresh) }
  }, [userEmail])
  return <header><button className="brand-button" onClick={() => navigate('overview')} aria-label="VeriSuri overview"><Brand /></button><nav className="desktop-nav" aria-label="Main navigation">{userEmail ? <><button className={view === 'home' ? 'active' : ''} onClick={() => navigate('home')}>Dashboard</button><button className={view === 'reports' ? 'active' : ''} onClick={() => navigate('reports')}>Report lookup</button><button className={view === 'alerts' ? 'active' : ''} onClick={() => navigate('alerts')}>Safety alerts</button><button className={view === 'report' ? 'active' : ''} onClick={() => navigate('report')}>Report incident</button><button className={view === 'my-reports' ? 'active' : ''} onClick={() => navigate('my-reports')}>My reports</button><button className={view === 'security' ? 'active' : ''} onClick={openSecurity}>Security</button>{canModerate && <button className={view === 'moderation' ? 'active' : ''} onClick={() => navigate('moderation')}>Moderation</button>}</> : <><button className={view === 'overview' ? 'active' : ''} onClick={() => navigate('overview')}>Overview</button><button className={view === 'contributors' ? 'active' : ''} onClick={() => navigate('contributors')}>Contributors</button></>}</nav><button className={`notification-bell ${view === 'alerts' ? 'active' : ''}`} onClick={() => navigate('alerts')} aria-label={unreadAlerts ? `${unreadAlerts} unread safety alerts` : 'Open safety alerts'}><Bell size={19} />{unreadAlerts > 0 && <span className="notification-count" aria-hidden="true">{unreadAlerts > 99 ? '99+' : unreadAlerts}</span>}</button><AccessibilityControls />{userEmail ? <div className="account-menu"><button className={`account-menu-trigger ${view === 'security' ? 'active' : ''}`} onClick={() => setAccountOpen(open => !open)} aria-expanded={accountOpen} aria-haspopup="menu">Account &amp; Security</button>{accountOpen && <div className="account-menu-panel" role="menu"><button role="menuitem" onClick={() => { setAccountOpen(false); navigate('my-reports') }}>My reports</button><button role="menuitem" onClick={openSecurityPage}>Account security</button><button role="menuitem" className="account-signout" onClick={signOut}>Sign out</button></div>}</div> : <button className="auth-button" onClick={openAuth}>Be a member</button>}</header>
}

function AuthDialog({ close }: { close: () => void }) { const [email, setEmail] = useState(''); const [notice, setNotice] = useState(''); const [loading, setLoading] = useState(false); const oauth = async (provider: 'google' | 'facebook') => { setLoading(true); try { await signInWithProvider(provider) } catch (error) { setNotice(error instanceof Error ? error.message : 'Could not start sign in.') } finally { setLoading(false) } }; const magic = async (event: React.FormEvent) => { event.preventDefault(); setLoading(true); try { await sendMagicLink(email); setNotice('Check your email for the VeriSuri sign-in link.') } catch (error) { setNotice(error instanceof Error ? error.message : 'Could not send the sign-in link.') } finally { setLoading(false) } }; return <div className="auth-overlay" role="dialog" aria-modal="true" aria-labelledby="auth-title"><section className="auth-dialog"><button className="dialog-close" onClick={close} aria-label="Close sign in">x</button><ShieldCheck /><h2 id="auth-title">Join VeriSuri</h2><p>Sign in to submit reports and manage your submitted data.</p>{isSupabaseConfigured ? <><div className="oauth-buttons"><button disabled={loading} onClick={() => oauth('google')}>Continue with Google</button><button disabled={loading} onClick={() => oauth('facebook')}>Continue with Facebook</button></div><div className="auth-divider"><span>or use email</span></div><form onSubmit={magic}><label htmlFor="auth-email">Email address</label><input id="auth-email" type="email" required value={email} onChange={event => setEmail(event.target.value)} placeholder="you@example.com" /><button className="primary-action" disabled={loading}>{loading ? 'Sending...' : 'Send sign-in link'}</button></form></> : <p className="form-error">Supabase authentication is not configured.</p>}{notice && <p className="privacy-note" role="status">{notice}</p>}</section></div> }

function CodenameDialog({ complete }: { complete: () => void }) { const [codename, setCodename] = useState(''); const [notice, setNotice] = useState(''); const [saving, setSaving] = useState(false); const submit = async (event: React.FormEvent) => { event.preventDefault(); setNotice(''); if (!/^[A-Za-z0-9][A-Za-z0-9 _-]{2,29}$/.test(codename.trim())) return setNotice('Use 3–30 letters, numbers, spaces, hyphens, or underscores.'); setSaving(true); try { await setProfileCodename(codename); complete() } catch (error) { setNotice(error instanceof Error ? error.message : 'Your codename could not be saved.') } finally { setSaving(false) } }; return <div className="auth-overlay codename-overlay" role="dialog" aria-modal="true" aria-labelledby="codename-title"><section className="auth-dialog codename-dialog"><Users /><p className="eyebrow">Complete your profile</p><h2 id="codename-title">Choose your VeriSuri codename</h2><p>This name identifies your opt-in confirmed contributions. It is separate from your email and can be changed later in Account &amp; Security.</p><form onSubmit={submit}><label htmlFor="codename">Codename</label><input id="codename" autoFocus autoComplete="nickname" maxLength={30} value={codename} onChange={event => setCodename(event.target.value)} placeholder="e.g. SafetyScout" /><small className="codename-help">3–30 characters: letters, numbers, spaces, hyphens, and underscores.</small><button className="primary-action" disabled={saving}>{saving ? 'Saving…' : 'Save codename'}</button></form>{notice && <p className="privacy-note" role="status">{notice}</p>}</section></div> }

function Overview({ navigate, member, userEmail, subscription, choosePlan, planNotice }: { navigate: (view: View) => void; member: () => void; userEmail: string | null; subscription: SubscriptionState; choosePlan: (plan: SubscriptionPlan) => void; planNotice: string }) { const plans: { plan: SubscriptionPlan; name: string; price: string; scans: string; detail: string }[] = [{ plan: 'free', name: 'Free', price: '₱0/month', scans: 'Up to 15/day', detail: 'No payment required. The shared allocation adjusts automatically to protect the monthly budget.' }, { plan: 'pro', name: 'Pro', price: '₱79/month', scans: 'Up to 30/day', detail: 'A fixed daily Web Risk allowance after verified payment.' }, { plan: 'premium', name: 'Premium', price: '₱149/month', scans: 'Up to 100/day', detail: 'A higher fixed daily Web Risk allowance after verified payment.' }]; return <main className="overview-page"><section className="overview-hero motion-item is-visible"><div><p className="eyebrow">Built for a safer Philippines</p><h1>Think twice.<br /><span>Check with VeriSuri.</span></h1><p>Check suspicious messages, links, payment requests, and reviewed community reports before you act.</p><div className="overview-actions"><button className="primary-action" onClick={member}>{userEmail ? 'Manage your plan' : 'Be a member'} <ChevronRight size={18} /></button><button className="secondary-action" onClick={() => navigate('home')}>Explore protection tools</button></div><p className="hero-assurance"><ShieldCheck size={16} /> Explainable checks, human moderation, and privacy-aware design.</p></div><div className="overview-orbit" aria-hidden="true"><div className="orbit-shield"><ShieldCheck /></div><span className="orbit-pill op-one">Message checks</span><span className="orbit-pill op-two">Link checks</span><span className="orbit-pill op-three">Report matching</span></div></section><section className="overview-section motion-item is-visible"><div className="section-heading"><div><p className="eyebrow">How it works</p><h2>Check. Understand. Act safely.</h2></div><p>Pause before sending money or following a suspicious link.</p></div><div className="how-grid"><article><b>01</b><h3>Check</h3><p>Paste a message or link, or enter a payment identifier.</p></article><article><b>02</b><h3>Understand</h3><p>Read clear risk signals, a score, and a safety recommendation.</p></article><article><b>03</b><h3>Act safely</h3><p>Verify through an official channel or submit a report for review.</p></article></div></section><section className="plans-section motion-item is-visible" aria-labelledby="plans-title"><div className="section-heading"><div><p className="eyebrow">Google Web Risk plans</p><h2 id="plans-title">Choose your daily URL-scan allowance.</h2></div><p>Free is ₱0/month. Its daily allocation can reduce fairly when many Free members share the monthly budget.</p></div><div className="plan-grid">{plans.map(item => { const current = subscription.subscription_plan === item.plan && subscription.subscription_status === 'active'; const pending = subscription.pending_plan === item.plan && subscription.subscription_status === 'pending_payment'; return <article className={`plan-card ${current ? 'current' : ''}`} key={item.plan}><div><h3>{item.name}</h3><strong>{item.price}</strong></div><b>{item.scans}</b><p>{item.detail}</p><button className={item.plan === 'premium' ? 'primary-action' : 'secondary-action'} onClick={() => userEmail ? choosePlan(item.plan) : member()} disabled={current || pending}>{current ? item.plan === 'free' ? 'Free plan active' : 'Current plan' : pending ? 'Payment setup pending' : item.plan === 'free' ? 'Activate Free' : `Choose ${item.name}`}</button></article> })}</div>{planNotice && <p className="plan-notice" role="status">{planNotice}</p>}<p className="plan-note">Paid plans become active only after payment verification. Until then, your active allowance remains Free.</p></section><section className="member-band motion-item is-visible"><div><ShieldCheck /><div><h2>Help build a safer digital Philippines.</h2><p>Reports are reviewed before they influence community results or model-improvement data.</p></div></div><button className="primary-action" onClick={member}>{userEmail ? 'Account settings' : 'Be a member'} <ChevronRight size={18} /></button></section></main> }

function Home({ navigate }: { navigate: (view: View) => void }) { const cards: [View, string, string, typeof ShieldCheck][] = [['pay', 'Before You Pay', 'Check a payment request', ShieldCheck], ['message', 'AI Message Analysis', 'Analyze suspicious messages', MessageSquareText], ['link', 'Link Checker', 'Verify a URL before opening', Link2], ['reports', 'Scam Reports Lookup', 'Search confirmed reports', ClipboardList]]; return <main className="screen home-screen"><section className="hero"><div className="hero-copy"><p className="eyebrow">Philippine anti-scam protection</p><h1>Check Before<br /><span>You Pay</span></h1><p>Use clear risk signals before you send money, click, or share.</p></div><div className="hero-shield"><ShieldCheck /></div></section><section className="feature-grid" aria-label="Protection tools">{cards.map(([id, title, caption, Icon]) => <button key={id} className="feature-card" onClick={() => navigate(id)}><span className="feature-icon"><Icon /></span><strong>{title}</strong><small>{caption}</small></button>)}</section><button className="recovery-strip" onClick={() => navigate('recovery')}><ShieldCheck /><span><b>I already sent money or shared an OTP</b><small>Start urgent recovery steps through official channels.</small></span><ChevronRight /></button><button className="report-strip" onClick={() => navigate('report')}><Flag /><span><b>Report a scam responsibly</b><small>Reports are reviewed before community matching.</small></span><ChevronRight /></button></main> }

function Tool({ type, navigate }: { type: 'pay' | 'message' | 'link' | 'reports' | 'my-reports'; navigate: (view: View) => void }) {
  const [value, setValue] = useState('')
  const [entityType, setEntityType] = useState('gcash')
  const [result, setResult] = useState<Assessment | null>(null)
  const [notice, setNotice] = useState('')
  const [loading, setLoading] = useState(false)
  if (type === 'my-reports') return <MyReports navigate={navigate} />
  const labels = { pay: ['Before You Pay', 'Enter a valid GCash, Maya, or bank payment identifier.'], message: ['AI Message Analysis', 'Paste a message to identify scam signals.'], link: ['Suspicious Link Checker', 'Paste one link, or a message containing exactly one link.'], reports: ['Scam Reports Lookup', 'Search reviewed community reports before you pay.'] } as const
  const entityTypes = type === 'pay' ? ['gcash', 'maya', 'bank'] : type === 'reports' ? ['gcash', 'maya', 'bank', 'phone', 'url'] : ['gcash', 'maya', 'bank', 'phone']
  const inputLabel = type === 'message' ? 'Message to analyze' : type === 'link' ? 'Link or message to check' : type === 'reports' && entityType === 'url' ? 'URL or message containing one URL' : type === 'reports' && entityType === 'phone' ? 'Phone number or message containing one Philippine mobile number' : type === 'pay' ? 'Payment identifier or message containing one Philippine mobile number' : 'Identifier to check'
  const placeholder = type === 'reports' && entityType === 'url' ? 'Paste a suspicious URL or the message that contains it' : type === 'reports' && entityType === 'phone' ? 'Paste a Philippine mobile number or the message that contains it' : type === 'pay' ? 'Paste a recipient number or a payment message containing one' : samples[type]
  const run = async () => { if (!value.trim()) return; setLoading(true); setNotice(''); try { setResult(await analyzeFeature(type, value, entityType)) } catch (error) { setNotice(error instanceof Error ? error.message : 'Unable to check this item.') } finally { setLoading(false) } }
  return <main className="screen tool-screen">
    <button className="back" onClick={() => navigate('home')}>Back to dashboard</button>
    <div className="tool-heading"><span className="tool-icon">{type === 'message' ? <MessageSquareText /> : type === 'link' ? <Link2 /> : type === 'reports' ? <ClipboardList /> : <ShieldCheck />}</span><h1>{labels[type][0]}</h1><p>{labels[type][1]}</p></div>
    {(type === 'pay' || type === 'reports') && <div className="type-tabs">{entityTypes.map(item => <button key={item} className={entityType === item ? 'active' : ''} onClick={() => setEntityType(item)}>{item}</button>)}</div>}
    <label className="input-label" htmlFor="check-value">{inputLabel}</label>
    <div className="field message-field"><textarea id="check-value" rows={type === 'message' ? 6 : 2} value={value} onChange={event => setValue(event.target.value)} placeholder={placeholder} /><button onClick={run} aria-label="Run check" disabled={loading}><Search /></button></div>
    <button className="primary-action" onClick={run} disabled={loading}>{loading ? 'Checking...' : type === 'reports' ? 'Search scam reports' : 'Run safety check'} <ChevronRight size={18} /></button>
    {notice && <p className="form-error">{notice}</p>}
    {result && <><Score assessment={result} context={type} /><AssessmentExplainability explanations={result.explanations ?? []} /><ScreeningEvidence highlights={result.highlights ?? []} probability={result.calibrated_scam_probability ?? null} basis={result.confidence_basis ?? null} link={result.link_intelligence ?? null} /><section className="signal-list"><h3>Technical signals</h3>{result.signals.map(signal => <p key={signal}><TriangleAlert />{signal}</p>)}</section></>}
  </main>
}

function Report({ navigate }: { navigate: (view: View) => void }) {
  const [entityType, setEntityType] = useState<ReportEntityType>('gcash')
  const [entityValue, setEntityValue] = useState('')
  const [narrative, setNarrative] = useState('')
  const [scamType, setScamType] = useState<'phishing' | 'investment' | 'marketplace' | 'impersonation' | 'loan' | 'romance' | 'job' | 'delivery' | 'other'>('phishing')
  const [paymentProvider, setPaymentProvider] = useState<'gcash' | 'maya' | 'bank' | 'card' | 'crypto' | 'not_applicable'>('not_applicable')
  const [amountRange, setAmountRange] = useState<'under_1000' | '1000_4999' | '5000_19999' | '20000_99999' | '100000_plus' | 'not_stated'>('not_stated')
  const [incidentAt, setIncidentAt] = useState('')
  const [incidentChannel, setIncidentChannel] = useState<'sms' | 'messaging_app' | 'social_media' | 'email' | 'call' | 'website' | 'marketplace' | 'other'>('sms')
  const [riskPattern, setRiskPattern] = useState<'none' | 'mule_account' | 'fake_job_offer' | 'lending_scam' | 'delivery_fee_scam' | 'unsolicited_app_download'>('none')
  const [evidence, setEvidence] = useState('')
  const [sample, setSample] = useState('')
  const [safe, setSafe] = useState(false)
  const [consent, setConsent] = useState(false)
  const [publicContributor, setPublicContributor] = useState(true)
  const [notice, setNotice] = useState('')
  const [loading, setLoading] = useState(false)
  const [submitted, setSubmitted] = useState(false)
  const submit = async (event: React.FormEvent) => {
    event.preventDefault(); setNotice(''); setSubmitted(false)
    if (!safe) return setNotice('Confirm that you removed sensitive details before submitting.')
    if (entityValue.trim().length < 3 || narrative.trim().length < 20) return setNotice('Provide a suspicious identifier and at least 20 characters of incident detail.')
    if (evidence.trim() && evidence.trim().length < 20) return setNotice('Redacted evidence must be at least 20 characters, or leave it blank.')
    if (consent && sample.trim().length < 30) return setNotice('Add a redacted sample of at least 30 characters, or turn off optional model consent.')
    setLoading(true)
    try {
      await submitScamReport({ entityType, entityValue, narrative, scamType, paymentProvider, amountRange, incidentAt, incidentChannel, riskPattern: entityType === 'url' || riskPattern !== 'unsolicited_app_download' ? riskPattern : 'none', redactedEvidence: evidence, privacyNoticeVersion: PRIVACY_NOTICE_VERSION, acknowledgesSafeSubmission: safe, trainingConsent: consent, redactedTrainingSample: sample, publicContributorConsent: publicContributor })
      setNotice('Report submitted for moderation. Similar identifier matches are flagged for moderator review; this report cannot affect community matching until confirmed.')
      setSubmitted(true)
      setEntityValue(''); setNarrative(''); setEvidence(''); setSample(''); setRiskPattern('none'); setSafe(false); setConsent(false); setPublicContributor(true)
    } catch (error) { setNotice(error instanceof Error ? error.message : 'Unable to submit the report.') } finally { setLoading(false) }
  }
  return <main className="screen tool-screen">
    <button className="back" onClick={() => navigate('home')}>Back to dashboard</button>
    <div className="tool-heading"><span className="tool-icon"><Flag /></span><h1>Report a scam</h1><p>Share only what is necessary. Reports are private and moderated.</p></div>
    <form className="check-panel" onSubmit={submit}>
      <div className="type-tabs">{(['gcash', 'maya', 'bank', 'phone', 'url', 'social'] as ReportEntityType[]).map(item => <button type="button" key={item} className={entityType === item ? 'active' : ''} onClick={() => setEntityType(item)}>{item}</button>)}</div>
      <label className="input-label" htmlFor="entity">Suspicious URL, number, account, or profile</label>
      <div className="field"><textarea id="entity" rows={1} value={entityValue} onChange={event => setEntityValue(event.target.value)} placeholder="Enter only the suspicious identifier you want reviewed" /></div>
      <div className="report-field-grid">
        <label>Scam type<select value={scamType} onChange={event => setScamType(event.target.value as typeof scamType)}><option value="phishing">Phishing</option><option value="investment">Investment</option><option value="marketplace">Marketplace</option><option value="impersonation">Impersonation</option><option value="loan">Loan</option><option value="romance">Romance</option><option value="job">Job offer</option><option value="delivery">Delivery</option><option value="other">Other</option></select></label>
        <label>Payment provider<select value={paymentProvider} onChange={event => setPaymentProvider(event.target.value as typeof paymentProvider)}><option value="not_applicable">No payment / not stated</option><option value="gcash">GCash</option><option value="maya">Maya</option><option value="bank">Bank transfer</option><option value="card">Card</option><option value="crypto">Crypto</option></select></label>
        <label>Amount range<select value={amountRange} onChange={event => setAmountRange(event.target.value as typeof amountRange)}><option value="not_stated">Not stated</option><option value="under_1000">Under PHP 1,000</option><option value="1000_4999">PHP 1,000–4,999</option><option value="5000_19999">PHP 5,000–19,999</option><option value="20000_99999">PHP 20,000–99,999</option><option value="100000_plus">PHP 100,000+</option></select></label>
        <label>How it reached you<select value={incidentChannel} onChange={event => setIncidentChannel(event.target.value as typeof incidentChannel)}><option value="sms">SMS</option><option value="messaging_app">Messaging app</option><option value="social_media">Social media</option><option value="email">Email</option><option value="call">Phone call</option><option value="website">Website</option><option value="marketplace">Marketplace</option><option value="other">Other</option></select></label>
        <label>Observed scam pattern<select value={riskPattern} onChange={event => setRiskPattern(event.target.value as typeof riskPattern)}><option value="none">No specific pattern selected</option><option value="mule_account">Mule-account recruitment or account rental</option><option value="fake_job_offer">Fake job offer with an upfront fee</option><option value="lending_scam">Lending scam with an upfront fee</option><option value="delivery_fee_scam">Delivery-fee scam</option>{entityType === 'url' && <option value="unsolicited_app_download">Prompted or caused an unsolicited app download</option>}</select></label>
        <label className="report-field-wide" htmlFor="incident-time">When did it happen? (optional)<input id="incident-time" type="datetime-local" value={incidentAt} onChange={event => setIncidentAt(event.target.value)} /></label>
      </div>
      <label className="input-label" htmlFor="narrative">What happened?</label>
      <div className="field message-field"><textarea id="narrative" rows={5} value={narrative} onChange={event => setNarrative(event.target.value)} placeholder="Describe what happened. Do not include passwords, OTPs, PINs, or full card details." /></div>
      <label className="input-label" htmlFor="evidence">Optional redacted evidence</label>
      <p className="report-privacy-hint">Paste a redacted excerpt, transaction reference, or notes for a moderator. Replace names, full account numbers, URLs, OTPs, and passwords with [REDACTED].</p>
      <div className="field message-field"><textarea id="evidence" rows={4} value={evidence} onChange={event => setEvidence(event.target.value)} placeholder="Optional: [REDACTED] text or evidence details for moderator review" /></div>
      <section className="privacy-consent"><p><b>Privacy and safe submission</b><br />We store a protected hash of the reported identifier for matching. Similar reports are marked as possible duplicates for moderator review, not automatically published.</p><label className="consent-row"><input type="checkbox" checked={safe} onChange={event => setSafe(event.target.checked)} /><span>I have the right to submit this report and removed passwords, OTPs, PINs, full card details, and unrelated personal information.</span></label><label className="consent-row optional"><input type="checkbox" checked={consent} onChange={event => setConsent(event.target.checked)} /><span><b>Optional:</b> I consent to provide a separate redacted sample for model improvement after moderator approval. This never happens automatically.</span></label><p className="report-privacy-hint"><b>Contributor acknowledgement:</b> after an Admin confirms this report, Contributors will show your VeriSuri codename and a restricted, non-clickable reference. You can remove it later from My reports. Full account details, URLs, and report text are never published.</p>{consent && <><label className="input-label" htmlFor="sample">Redacted message sample</label><div className="field message-field"><textarea id="sample" rows={4} value={sample} onChange={event => setSample(event.target.value)} placeholder="Replace names, account numbers, links, and OTPs with [REDACTED]." /></div></>}</section>
      <p className="data-link">Notice version {PRIVACY_NOTICE_VERSION}. <button type="button" onClick={() => navigate('privacy')}>Read how VeriSuri handles data</button></p>
      <button className="primary-action" disabled={loading || !isSupabaseConfigured}>{loading ? 'Submitting...' : 'Submit for review'} <ChevronRight size={18} /></button>
      {!isSupabaseConfigured && <p className="form-error">Report submission needs Supabase configuration.</p>}{notice && <p className="privacy-note" role="status">{notice}</p>}{submitted && <button type="button" className="secondary-action report-status-link" onClick={() => navigate('my-reports')}>View my report status</button>}
    </form>
  </main>
}

function MyReports({ navigate }: { navigate: (view: View) => void }) {
  const [items, setItems] = useState<MyReport[]>([])
  const [notice, setNotice] = useState('')
  const [loading, setLoading] = useState(true)
  const [sharing, setSharing] = useState<string | null>(null)
  const load = () => { setLoading(true); setNotice(''); getMyReports().then(setItems).catch(error => setNotice(error instanceof Error ? error.message : 'Unable to load your report history.')).finally(() => setLoading(false)) }
  useEffect(() => { load() }, [])
  const label = (value: string) => value.replace(/_/g, ' ')
  const setVisibility = async (report: MyReport, visible: boolean) => {
    setSharing(report.id); setNotice('')
    try {
      await setReportContributorVisibility(report.id, visible)
      setItems(current => current.map(item => item.id === report.id ? { ...item, public_contributor_opt_in: visible } : item))
      setNotice(visible ? 'Your confirmed contribution is now visible to visitors using your codename and a restricted reference.' : 'Your contribution was removed from the public Contributors list.')
    } catch (error) { setNotice(error instanceof Error ? error.message : 'Could not update contributor visibility.') }
    finally { setSharing(null) }
  }
  return <main className="screen tool-screen my-reports-screen">
    <button className="back" onClick={() => navigate('home')}>Back to dashboard</button>
    <div className="tool-heading"><span className="tool-icon"><ClipboardList /></span><h1>My reports</h1><p>Track reports you submitted. Pending reports remain private until an authorized moderator makes a decision.</p></div>
    <section className="my-reports-intro"><ShieldCheck /><p><b>Verification protection:</b> only confirmed reports can influence community matching or public contributor recognition.</p></section>
    {loading ? <p className="privacy-note">Loading your private report history...</p> : <section className="my-reports-list" aria-label="Your submitted reports">{items.length ? items.map(report => <article className="my-report-card" key={report.id}><div className="my-report-heading"><span className={`report-status status-${report.status}`}>{report.status}</span><small>Submitted {new Date(report.created_at).toLocaleString()}</small></div><h2>{report.reported_entities.map(entity => `${label(entity.entity_type)} ending ${entity.entity_last4 ?? 'hidden'}`).join(' / ') || 'Protected report reference'}</h2><div className="my-report-tags"><span>{label(report.scam_type)}</span><span>{label(report.payment_provider)}</span><span>{label(report.incident_channel)}</span>{report.risk_pattern !== 'none' && <span>{label(report.risk_pattern)}</span>}</div><p>{report.status === 'pending' ? 'Awaiting moderator review. It is not searchable by other members.' : report.status === 'confirmed' ? 'Confirmed by a moderator. Matching is now enabled for this protected identifier.' : 'The report was reviewed but not confirmed. It does not affect community matching.'}</p>{report.status === 'confirmed' && <div className="contributor-visibility"><div><b>{report.public_contributor_opt_in ? 'Visible in Contributors' : 'Not yet visible in Contributors'}</b><small>Visitors see only your codename and a limited, non-clickable reference.</small></div><button className="secondary-action" disabled={sharing === report.id} onClick={() => void setVisibility(report, !report.public_contributor_opt_in)}>{sharing === report.id ? 'Saving...' : report.public_contributor_opt_in ? 'Remove from Contributors' : 'Show in Contributors'}</button></div>}{report.reviewed_at && <small>Reviewed {new Date(report.reviewed_at).toLocaleString()}</small>}</article>) : <div className="empty-state"><p>You have not submitted any reports yet.</p><button className="secondary-action" onClick={() => navigate('report')}>Report an incident</button></div>}</section>}
    {notice && <p className="privacy-note" role="status">{notice}</p>}
  </main>
}

function Moderation({ navigate }: { navigate: (view: View) => void }) {
  const [queue, setQueue] = useState<ModerationReport[]>([])
  const [notice, setNotice] = useState('')
  const [loadError, setLoadError] = useState('')
  const [loading, setLoading] = useState(true)
  const [active, setActive] = useState<string | null>(null)
  const load = () => { setLoading(true); setLoadError(''); getModeratorQueue().then(setQueue).catch(error => setLoadError(error instanceof Error ? error.message : 'Unable to load moderation queue.')).finally(() => setLoading(false)) }
  useEffect(() => { load() }, [])
  const decide = async (report: ModerationReport, decision: 'confirmed' | 'rejected') => { setActive(report.id); try { await reviewScamReport(report.id, decision, decision === 'confirmed' ? 'Verified by moderator review.' : 'Not sufficiently verified.'); setQueue(current => current.filter(item => item.id !== report.id)); setNotice(`Report ${decision}.`) } catch (error) { setNotice(error instanceof Error ? error.message : 'Unable to save review.') } finally { setActive(null) } }
  return <main className="screen tool-screen moderation-screen">
    <button className="back" onClick={() => navigate('home')}>Back to dashboard</button>
    <div className="tool-heading"><span className="tool-icon"><ShieldCheck /></span><h1>Moderation queue</h1><p>Confirm reports only when evidence is adequate. Confirmed results can affect community matching.</p></div>
    <button className="secondary-action moderation-refresh" onClick={load} disabled={loading}>{loading ? 'Refreshing queue...' : 'Refresh queue'}</button>
    {loading ? <p className="privacy-note">Loading pending reports...</p> : loadError ? <section className="moderation-access-error" role="alert"><h2>Moderation queue is not available for this session</h2><p>{loadError}</p><p>Reports remain safely stored as pending. Complete the required access step, then refresh the queue.</p>{loadError.includes('MFA') && <button className="secondary-action" onClick={() => navigate('security')}>Open account security</button>}</section> : <section className="moderation-list">{queue.length ? queue.map(report => <article className="moderation-card" key={report.id}>
      <div className="moderation-meta"><b>{report.reported_entities.map(entity => `${entity.entity_type} ending ${entity.entity_last4 ?? 'hidden'}`).join(' / ')}</b><small>{new Date(report.created_at).toLocaleString()}</small></div>
      <div className="moderation-details"><span>{report.scam_type.replace('_', ' ')}</span><span>{report.payment_provider.replace('_', ' ')}</span><span>{report.amount_range.replace(/_/g, ' ')}</span><span>{report.incident_channel.replace(/_/g, ' ')}</span>{report.risk_pattern !== 'none' && <span>{report.risk_pattern.replace(/_/g, ' ')}</span>}{report.incident_at && <span>{new Date(report.incident_at).toLocaleString()}</span>}</div>
      {report.duplicate_count > 0 && <p className="moderation-duplicate">Possible duplicate: {report.duplicate_count} existing pending or confirmed report(s) share this protected identifier. Review independently before deciding.</p>}
      <p>{report.narrative}</p>
      {report.redacted_evidence && <p className="moderation-evidence"><b>Redacted evidence:</b> {report.redacted_evidence}</p>}
      {report.training_consent && <p className="training-tag">A separately redacted sample is awaiting model-data review.</p>}
      <div className="moderation-actions"><button disabled={active === report.id} onClick={() => decide(report, 'rejected')}>Reject</button><button className="approve" disabled={active === report.id} onClick={() => decide(report, 'confirmed')}>{active === report.id ? 'Saving...' : 'Confirm report'}</button></div>
    </article>) : <p className="empty-state">No pending reports are currently in this queue. Newly submitted reports stay private until they are loaded here and reviewed. Use Refresh queue after a new submission.</p>}</section>}
    <ModeratedAlertPanel />
    {notice && <p className="privacy-note" role="status">{notice}</p>}
  </main>
}

function Privacy({ navigate, signedIn }: { navigate: (view: View) => void; signedIn: boolean }) { const [notice, setNotice] = useState(''); const [loading, setLoading] = useState(false); const request = async () => { setLoading(true); try { await requestDataDeletion(); setNotice('Your request was recorded. Pending opted-in training samples were withdrawn from review.') } catch (error) { setNotice(error instanceof Error ? error.message : 'Could not submit the request.') } finally { setLoading(false) } }; return <main className="screen tool-screen privacy-screen"><button className="back" onClick={() => navigate('overview')}>Back to overview</button><div className="tool-heading"><span className="tool-icon"><ShieldCheck /></span><h1>Privacy and data use</h1><p>Product implementation notice, version {PRIVACY_NOTICE_VERSION}</p></div><section className="privacy-card"><h2>What we collect</h2><p>Reports contain a narrative and a one-way hash of the reported identifier. Do not provide passwords, OTPs, PINs, full accounts, full card numbers, or unrelated personal data.</p><h2>How training is handled</h2><p>Model-improvement data is opt-in, supplied separately in redacted form, and remains pending until a moderator approves it. Reporting a scam is not permission to train on it.</p><h2>Your choices</h2><p>You can report without contributing training data. You may request deletion of data connected to your account. This notice must be completed with your organization’s DPO contact details and formally reviewed before public launch.</p>{signedIn ? <button className="secondary-action deletion-button" disabled={loading} onClick={request}>{loading ? 'Submitting request...' : 'Request deletion of my submitted data'}</button> : <p className="privacy-note">Sign in to request deletion of data connected to your account.</p>}{notice && <p className="privacy-note" role="status">{notice}</p>}</section></main> }

function Alerts({ navigate }: { navigate: (view: View) => void }) {
  const [items, setItems] = useState<Alert[]>([])
  const [readIds, setReadIds] = useState<string[]>([])
  const [signedIn, setSignedIn] = useState(false)
  const [notice, setNotice] = useState('')
  const [selected, setSelected] = useState<Alert | null>(null)
  const load = async () => {
    try {
      const alerts = await getAlerts(); setItems(alerts)
      const { data: { user } } = supabase ? await supabase.auth.getUser() : { data: { user: null } }
      setSignedIn(Boolean(user))
      setReadIds(user ? await getReadAlertIds(alerts.map(alert => alert.id)) : [])
    } catch (error) { setNotice(error instanceof Error ? error.message : 'Alerts are unavailable.') }
  }
  useEffect(() => { void load() }, [])
  const markRead = async (ids: string[]) => {
    if (!signedIn) { setNotice('Sign in to save your alert read status across devices.'); return }
    try {
      await markAlertsRead(ids)
      setReadIds(current => [...new Set([...current, ...ids])])
      window.dispatchEvent(new Event('verisuri:alerts-read'))
    } catch (error) { setNotice(error instanceof Error ? error.message : 'Could not save alert read status.') }
  }
  const openReview = async (alert: Alert) => { await markRead([alert.id]); setSelected(alert) }
  if (selected) return <SafetyReview alert={selected} back={() => setSelected(null)} />
  return <main className="screen tool-screen alerts-screen">
    <button className="back" onClick={() => navigate('home')}>Back to dashboard</button>
    <div className="tool-heading"><span className="tool-icon"><Bell /></span><h1>Safety alerts</h1><p>Only moderator-verified official advisories and privacy-limited community alerts appear here.</p></div>
    <div className="alerts-toolbar"><button className="secondary-action" onClick={() => void markRead(items.map(item => item.id))} disabled={!items.length}>Mark all as read</button></div>
    <section className="alert-list">{items.length ? items.map(item => <article className={`alert-item verified-alert ${readIds.includes(item.id) ? '' : 'unread'} ${item.severity === 'high' ? 'danger' : item.severity === 'medium' ? 'warning' : ''}`} key={item.id}>
      <span><TriangleAlert /></span><div><p className="verified-label">Verified advisory</p><h3>{item.title}</h3><p>{item.summary}</p><div className="alert-details"><small>Platform: {item.affected_platform}</small>{item.region && <small>Region: {item.region}</small>}<small>Published: {new Date(item.published_at).toLocaleDateString()}</small><small>Review by: {new Date(item.review_at).toLocaleDateString()}</small></div><button className="alert-open-review" onClick={() => void openReview(item)}>Read safety review <ChevronRight /></button></div>
    </article>) : <p className="empty-state">No verified, active advisories are available yet.</p>}</section>
    {notice && <p className="privacy-note" role="status">{notice}</p>}
  </main>
}

function SafetyReview({ alert, back }: { alert: Alert; back: () => void }) {
  return <main className="screen tool-screen alerts-screen">
    <button className="back" onClick={back}>Back to alerts</button>
    <div className="tool-heading"><span className="tool-icon"><ShieldCheck /></span><h1>Safety review</h1><p>Review the verified advisory, then use only independently verified support channels.</p></div>
    <section className="alert-review"><article className="alert-review-card"><div><p className="verified-label">Verified safety alert</p><h2>{alert.title}</h2></div><p>{alert.summary}</p><div className="alert-review-meta"><span>{alert.severity} risk</span><span>{alert.affected_platform}</span>{alert.region && <span>{alert.region}</span>}<span>Review by {new Date(alert.review_at).toLocaleDateString()}</span></div><ul className="alert-review-checklist"><li><ShieldCheck />Do not use phone numbers, links, or payment details contained in a suspicious message.</li><li><ShieldCheck />Verify through the provider&apos;s official app, website, or known support channel.</li><li><ShieldCheck />Save redacted evidence and report the incident if you were affected.</li></ul><div className="alert-review-actions"><a href={alert.source_url} target="_blank" rel="noopener noreferrer">Open verified source: {alert.source_name}</a><button className="secondary-action" onClick={back}>Return to alerts</button></div></article></section>
  </main>
}

function Contributors({ navigate }: { navigate: (view: View) => void }) {
  const [items, setItems] = useState<Contributor[]>([])
  const [notice, setNotice] = useState('')
  useEffect(() => { getContributors().then(setItems).catch(error => setNotice(error instanceof Error ? error.message : 'Contributors are unavailable.')) }, [])
  return <main className="screen tool-screen contributors-screen">
    <button className="back" onClick={() => navigate('home')}>Back to dashboard</button>
    <div className="tool-heading"><span className="tool-icon"><Users /></span><h1>Community contributors</h1><p>Verified report acknowledgements visible to everyone after Admin confirmation.</p></div>
    <section className="contributors-intro"><ShieldCheck /><div><b>Verified public acknowledgement</b><p>Only moderator-confirmed reports appear. References are inert text—not links—and never reveal full account details, report narratives, or URL paths.</p></div></section>
    <section className="contributors-list" aria-label="Confirmed community contributors">{items.length ? items.map(item => <article className="contributor-card" key={item.id}><div className="contributor-avatar" aria-hidden="true">{item.contributor_name.slice(0, 1).toUpperCase()}</div><div className="contributor-copy"><div className="contributor-heading"><h2>{item.contributor_name}</h2><span>Confirmed contribution</span></div><p>Reported {item.scam_type.replace(/_/g, ' ')} through {item.incident_channel.replace(/_/g, ' ')}.</p><code className="inert-reference" aria-label={`Non-clickable submitted reference: ${item.reference}`}>{item.reference}</code><small>Confirmed {new Date(item.created_at).toLocaleDateString()}</small></div></article>) : <p className="empty-state">No moderator-confirmed contributors are published yet. They appear here automatically after Admin confirmation.</p>}</section>
    {notice && <p className="privacy-note" role="status">{notice}</p>}
  </main>
}

function FeedArchitecture() { return <><VerifiedAlertsPreview openAlerts={() => { window.location.hash = '#/alerts' }} /><section className="feed-architecture saas-reveal" aria-labelledby="feed-architecture-title"><div className="section-heading"><div><p className="eyebrow">Starting URL protection</p><h2 id="feed-architecture-title">Zero-API-fee threat intelligence.</h2></div><p>Live public threat feeds are combined with VeriSuri’s explainable Python checks. A clean result never guarantees that a link is safe.</p></div><div className="feed-flow"><div className="feed-origin"><Link2 /><h3>VeriSuri URL Scanner</h3></div><ArrowDown className="feed-arrow" aria-hidden="true" /><div className="feed-sources"><article><ShieldCheck /><h3>PhishDestroy</h3><p>Live phishing and scam domain reputation</p></article><article><Database /><h3>CERT Polska</h3><p>Known dangerous domains</p></article></div><ArrowDown className="feed-arrow" aria-hidden="true" /><article className="feed-engine"><BrainCircuit /><h3>Your Python Detection Engine</h3><p>URL structure, suspicious keywords, lookalike domains, and transparent risk scoring.</p></article><ArrowDown className="feed-arrow" aria-hidden="true" /><div className="feed-outcome"><ShieldCheck /><h3>VeriSuri Risk Assessment</h3><p>Evidence, uncertainty, score, and a safer next action.</p></div></div><p className="feed-disclosure">Powered in part by PhishDestroy CTI (CC BY 4.0). Google Web Risk remains in the codebase as an optional future commercial source and is disabled by default.</p></section></> }

function BottomNav({ view, navigate, signedIn, canModerate, openAccount }: { view: View; navigate: (view: View) => void; signedIn: boolean; canModerate: boolean; openAccount: () => void }) {
  const [moreOpen, setMoreOpen] = useState(false)
  useEffect(() => {
    if (!moreOpen) return
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => { document.body.style.overflow = previousOverflow }
  }, [moreOpen])
  const go = (destination: View) => { setMoreOpen(false); navigate(destination) }
  const isCheckActive = view === 'pay' || view === 'message' || view === 'link'
  const isMoreActive = !['home', 'pay', 'message', 'link', 'reports', 'alerts'].includes(view)
  return <>
    {moreOpen && <div className="mobile-nav-overlay" role="dialog" aria-modal="true" aria-labelledby="mobile-nav-title">
      <section className="mobile-nav-sheet" id="mobile-nav-panel">
        <div className="mobile-nav-sheet-header"><div><p className="eyebrow">VeriSuri navigation</p><h2 id="mobile-nav-title">More ways to stay protected</h2></div><button className="mobile-nav-close" onClick={() => setMoreOpen(false)} aria-label="Close more navigation"><X /></button></div>
        <nav className="mobile-nav-links" aria-label="More navigation">
          <div><p>Explore</p><button onClick={() => go('overview')}>Overview</button><button onClick={() => go('home')}>Dashboard</button><button onClick={() => go('contributors')}>Contributors</button></div>
          <div><p>Protection tools</p><button onClick={() => go('pay')}>Before You Pay</button><button onClick={() => go('message')}>AI Message Analysis</button><button onClick={() => go('link')}>Suspicious Link Checker</button><button onClick={() => go('reports')}>Scam Reports Lookup</button></div>
          <div><p>Get help</p><button onClick={() => go('report')}>Report an incident</button><button onClick={() => go('recovery')}>I sent money or shared an OTP</button><button onClick={() => go('vault')}>Evidence Vault</button><button onClick={() => go('alerts')}>Safety alerts</button></div>
          <div><p>Settings</p><button onClick={() => { setMoreOpen(false); window.dispatchEvent(new Event('verisuri:open-accessibility')) }}>Accessibility settings</button></div>
          {(signedIn || canModerate) && <div><p>Account</p>{signedIn && <><button onClick={() => go('my-reports')}>My reports</button><button onClick={() => go('security')}>Account &amp; security</button><button onClick={() => { setMoreOpen(false); openAccount() }}>Sign out</button></>}{canModerate && <button onClick={() => go('moderation')}>Moderation</button>}</div>}
        </nav>
      </section>
    </div>}
    <nav className="bottom-nav" aria-label="Mobile navigation">
      <button className={view === 'home' ? 'active' : ''} onClick={() => go('home')}><HomeIcon /><span>Home</span></button>
      <button className={isCheckActive ? 'active' : ''} onClick={() => go('pay')}><ShieldCheck /><span>Check</span></button>
      <button className={view === 'reports' ? 'active' : ''} onClick={() => go('reports')}><ClipboardList /><span>Reports</span></button>
      <button className={view === 'alerts' ? 'active' : ''} onClick={() => go('alerts')}><Bell /><span>Alerts</span></button>
      <button className={moreOpen || isMoreActive ? 'active' : ''} onClick={() => setMoreOpen(open => !open)} aria-expanded={moreOpen} aria-controls="mobile-nav-panel"><Menu /><span>More</span></button>
    </nav>
  </>
}

export default function ProductionApp() { const [view, setView] = useState<View>(fromHash); const [userEmail, setUserEmail] = useState<string | null>(null); const [role, setRole] = useState<string | null>(null); const [subscription, setSubscription] = useState<SubscriptionState>(freeSubscription); const [authOpen, setAuthOpen] = useState(false); const [codenameOpen, setCodenameOpen] = useState(false); const [planNotice, setPlanNotice] = useState(''); useAppScrollReveals(view); const navigate = (next: View) => { if (window.location.hash === `#/${next}`) { setView(next); scrollToTop() } else window.location.hash = `#/${next}` }; useEffect(() => { const sync = () => { setView(fromHash()); scrollToTop() }; window.addEventListener('hashchange', sync); return () => window.removeEventListener('hashchange', sync) }, []); useEffect(() => { const client = supabase; if (!client) return; const sync = async () => { try { const { data } = await client.auth.getUser(); setUserEmail(data.user?.email ?? null); if (!data.user) { setRole(null); setCodenameOpen(false); setSubscription(freeSubscription); return }; const { data: profile } = await client.from('profiles').select('role,subscription_plan,subscription_status,pending_plan').eq('id', data.user.id).maybeSingle(); setRole(profile?.role ?? 'user'); const codename = await getProfileCodename(); setCodenameOpen(codename === null); if (profile?.subscription_plan && profile.subscription_status) { setSubscription(profile as SubscriptionState); return } try { const free = await chooseSubscriptionPlan('free'); setSubscription(free); setPlanNotice('Your Free plan is active. No payment is required.') } catch (error) { setSubscription(freeSubscription); setPlanNotice(error instanceof Error ? error.message : 'Free plan setup is unavailable right now.') } } catch { setUserEmail(null); setRole(null); setCodenameOpen(false); setSubscription(freeSubscription) } }; void sync(); const { data: { subscription } } = client.auth.onAuthStateChange(() => { void sync() }); return () => subscription.unsubscribe() }, []); const isModerator = role === 'moderator' || role === 'admin'; const auth = async () => { if (userEmail) { try { await signOut() } catch { setAuthOpen(true) } } else setAuthOpen(true) }; const selectPlan = async (plan: SubscriptionPlan) => { try { const next = await chooseSubscriptionPlan(plan); setSubscription(next); setPlanNotice(plan === 'free' ? 'Your Free plan is active. No payment is required.' : `${plan === 'pro' ? 'Pro' : 'Premium'} plan selected. Payment verification is required before activation.`) } catch (error) { setPlanNotice(error instanceof Error ? error.message : 'Could not update your plan. Please try again.') } }; const overview = <><Overview navigate={navigate} member={auth} userEmail={userEmail} subscription={subscription} choosePlan={plan => void selectPlan(plan)} planNotice={planNotice} /><FeedArchitecture /></>; const page = view === 'overview' ? overview : view === 'home' ? <Home navigate={navigate} /> : view === 'alerts' ? <Alerts navigate={navigate} /> : view === 'report' ? <Report navigate={navigate} /> : view === 'contributors' ? <Contributors navigate={navigate} /> : view === 'recovery' ? <IncidentRecovery report={() => navigate('report')} /> : view === 'vault' ? <EvidenceVault back={() => navigate('home')} /> : view === 'security' ? userEmail ? <AccountSecurity back={() => navigate('overview')} isStaff={isModerator} /> : <Privacy navigate={navigate} signedIn={false} /> : view === 'moderation' ? isModerator ? <Moderation navigate={navigate} /> : <Privacy navigate={navigate} signedIn={Boolean(userEmail)} /> : view === 'privacy' ? <Privacy navigate={navigate} signedIn={Boolean(userEmail)} /> : <Tool type={view} navigate={navigate} />; return <div className={`app-shell antialiased page-${view}`} onPointerMove={followBackgroundElectricity} onPointerLeave={event => event.currentTarget.classList.remove('electric-active')}><a className="skip-link" href="#main-content">Skip to main content</a><div className="ambient ambient-one" /><div className="ambient ambient-two" /><div className="app-canvas"><Header view={view} navigate={navigate} userEmail={userEmail} canModerate={isModerator} openAuth={auth} openSecurity={() => navigate('security')} /><div id="main-content" tabIndex={-1}><Suspense fallback={<main className="screen"><p className="privacy-note" role="status">Loading secure account tools…</p></main>}>{page}</Suspense></div><BottomNav view={view} navigate={navigate} signedIn={Boolean(userEmail)} canModerate={isModerator} openAccount={auth} /></div>{authOpen && <AuthDialog close={() => setAuthOpen(false)} />}{codenameOpen && <CodenameDialog complete={() => setCodenameOpen(false)} />}</div> }
