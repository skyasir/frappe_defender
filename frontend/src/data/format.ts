export const severityTheme: Record<string, 'gray' | 'blue' | 'amber' | 'red'> = {
  Low: 'blue',
  Medium: 'amber',
  High: 'red',
  Critical: 'red',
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
