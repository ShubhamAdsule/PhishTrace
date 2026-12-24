import type { IconName } from './icons.ts'

export const GROUPS = [
  { name: 'Summary', icon: 'dashboard', sections: ['Overview', 'Case management'] },
  {
    name: 'Email Analysis',
    icon: 'mail',
    sections: ['Email details', 'Authentication', 'Headers and routing', 'Message content'],
  },
  {
    name: 'Evidence',
    icon: 'file',
    sections: ['URLs', 'Attachments', 'IOC explorer', 'Threat intelligence'],
  },
  {
    name: 'Analysis',
    icon: 'search',
    sections: ['Investigation graph', 'Related cases', 'MITRE ATT&CK', 'Playbooks'],
  },
  { name: 'Records', icon: 'cases', sections: ['Timeline', 'Reports'] },
] as const satisfies readonly { name: string; icon: IconName; sections: readonly string[] }[]

export type Section = (typeof GROUPS)[number]['sections'][number]
export const ORDER: Section[] = GROUPS.flatMap((g) => [...g.sections])
