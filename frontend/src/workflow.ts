import type { CaseStatus } from './api/types.ts'

// Mirrors TRANSITIONS in backend/phishtrace/cases.py, which enforces it.
export const NEXT: Record<CaseStatus, CaseStatus[]> = {
  new: ['in_progress', 'escalated', 'closed'],
  in_progress: ['pending_review', 'escalated', 'resolved', 'closed'],
  pending_review: ['in_progress', 'escalated', 'resolved'],
  escalated: ['in_progress', 'pending_review', 'resolved', 'closed'],
  resolved: ['closed', 'reopened'],
  closed: ['reopened'],
  reopened: ['in_progress', 'pending_review', 'escalated', 'resolved', 'closed'],
}
