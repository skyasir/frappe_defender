export const severityTheme: Record<string, 'gray' | 'blue' | 'amber' | 'red'> = {
  Low: 'blue',
  Medium: 'gray',
  High: 'amber',
  Critical: 'red',
}

// The tinted square behind an alert's icon.
export const severityTile: Record<string, string> = {
  Low: 'bg-surface-blue-2 text-ink-blue-5',
  Medium: 'bg-surface-gray-2 text-ink-gray-6',
  High: 'bg-surface-amber-2 text-ink-amber-5',
  Critical: 'bg-surface-red-2 text-ink-red-5',
}

export const statusTile: Record<string, string> = {
  Pass: 'bg-surface-green-2 text-ink-green-5',
  Warn: 'bg-surface-amber-2 text-ink-amber-5',
  Fail: 'bg-surface-red-2 text-ink-red-5',
}

export const statusIcon: Record<string, string> = {
  Pass: 'lucide-circle-check',
  Warn: 'lucide-triangle-alert',
  Fail: 'lucide-circle-x',
}

export const alertIcon: Record<string, string> = {
  'New User': 'lucide-user-plus',
  'Privileged Role': 'lucide-shield-alert',
  'API Key': 'lucide-key-round',
  'Server Script': 'lucide-square-terminal',
  'Failed Logins': 'lucide-lock-keyhole',
  'New IP Login': 'lucide-map-pin',
  'Settings Weakened': 'lucide-shield-off',
  'Integration Change': 'lucide-webhook',
  'Client Script': 'lucide-file-code-2',
  'Permission Change': 'lucide-user-cog',
  Impersonation: 'lucide-venetian-mask',
  'Password Spraying': 'lucide-lock-keyhole',
  'Data Export': 'lucide-download',
  'Mass Deletion': 'lucide-trash-2',
  'Risky File': 'lucide-file-warning',
  'Automation Burst': 'lucide-zap',
  'App Code': 'lucide-file-code',
  'Possible Attack': 'lucide-siren',
  Scan: 'lucide-scan-line',
}

export const statusTheme: Record<string, 'green' | 'amber' | 'red' | 'gray'> = {
  Pass: 'green',
  Warn: 'amber',
  Fail: 'red',
  OK: 'green',
  'Rotate Soon': 'amber',
  'Rotate Now': 'red',
  'Not Tracked Yet': 'gray',
}

export const ratingTheme: Record<string, 'green' | 'amber' | 'red'> = {
  Good: 'green',
  'Needs Attention': 'amber',
  'At Risk': 'red',
}

export function timeAgo(value?: string) {
  if (!value) return ''
  const then = new Date(value.replace(' ', 'T')).getTime()
  const mins = Math.round((Date.now() - then) / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins} min ago`
  const hours = Math.round(mins / 60)
  if (hours < 24) return `${hours} h ago`
  return `${Math.round(hours / 24)} d ago`
}

export function clock(value?: string) {
  if (!value) return ''
  return value.replace(' ', 'T').slice(11, 16)
}

export const deskSlug = (doctype: string) => doctype.toLowerCase().replace(/ /g, '-')

// An attack alert's details are plain text in three parts: a summary, "What happened:" lines
// ("- 12:38 New User: ... (user, IP 1.2.3.4)") and "Do this now:" steps ("1. ...").
export function parseDetails(details?: string) {
  const out = { summary: '', happened: [] as { time: string; type: string; text: string; meta: string }[], steps: [] as string[] }
  if (!details) return out
  let part: 'summary' | 'happened' | 'steps' = 'summary'
  const summary: string[] = []
  for (const raw of details.split('\n')) {
    const line = raw.trim()
    if (/^what happened:?$/i.test(line)) part = 'happened'
    else if (/^do this now:?$/i.test(line)) part = 'steps'
    else if (!line) continue
    else if (part === 'happened' && line.startsWith('- ')) {
      const m = line.slice(2).match(/^(\d{1,2}:\d{2})\s+([^:]+):\s+(.*?)(?:\s+\(([^)]*)\))?$/)
      out.happened.push(m ? { time: m[1], type: m[2], text: m[3], meta: m[4] || '' } : { time: '', type: '', text: line.slice(2), meta: '' })
    } else if (part === 'steps') out.steps.push(line.replace(/^\d+\.\s*/, ''))
    else summary.push(line)
  }
  out.summary = summary.join('\n')
  return out
}
