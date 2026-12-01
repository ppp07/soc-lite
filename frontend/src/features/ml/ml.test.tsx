import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it } from 'vitest'

import type { Role } from '../../api/schemas/workflow'
import { renderApp } from '../../test/renderApp'
import { server } from '../../test/server'
import {
  makeAlert,
  makeAlertDetail,
  page,
  resetSession,
  mockSession,
} from '../../test/workflowFixtures'

afterEach(resetSession)

const ID = 'a'.repeat(24)

const feedback = {
  total: 0,
  true_positive: 0,
  false_positive: 0,
  unsure: 0,
  precision: null as number | null,
  minimum_judged_for_precision: 20,
  note: 'Analyst verdicts only. Never fed back into the model.',
}
const run = {
  status: 'ok' as const,
  started_at: '2026-12-01T10:00:00Z',
  finished_at: '2026-12-01T10:00:02Z',
  model_version: 'if-20261201t090000z-abcd1234',
  events_scanned: 900,
  windows_scored: 40,
  windows_skipped_few_events: 3,
  anomalies: 2,
  alerts_created: 1,
  alerts_updated: 0,
  alerts_unchanged: 1,
  alerts_suppressed: 0,
  alerts_capped: 0,
}
const model = {
  version: 'if-20261201t090000z-abcd1234',
  created_at: '2026-12-01T09:00:00Z',
  threshold: 0.648,
  window_seconds: 900,
  training_data_kind: 'synthetic',
  training_windows: 1689,
  evaluation: {
    data_kind: 'synthetic',
    notice: 'Computed on SIMULATED data. Not evidence of detection accuracy on real traffic.',
    sample_size_notice:
      'The evaluation set holds few attack windows, so every figure carries wide uncertainty.',
    metrics: {
      precision: 0.74,
      recall: 0.925,
      false_positive_rate: 0.0077,
      f1: 0.82,
      roc_auc: 0.9966,
      average_precision: 0.88,
      prevalence: 0.0233,
      confidence_intervals_95: {
        precision: [0.6045, 0.8413],
        recall: [0.8014, 0.9742],
        false_positive_rate: [0.0045, 0.0132],
      },
      projected_precision_by_prevalence: { '0.01': 0.54, '0.001': 0.11 },
    },
    per_scenario: {
      brute_force: { injected: 12, scored: 12, detected: 12, recall_of_injected: 1 },
      low_and_slow: {
        injected: 6,
        scored: 6,
        detected: 3,
        recall_of_injected: 0.5,
        recall_ci_95: [0.1876, 0.8124],
      },
    },
  },
  library_versions: {},
}
const status = (over: Record<string, unknown> = {}) => ({
  enabled: true,
  running: false,
  advisory_only: true,
  model,
  last_run: run,
  feedback,
  notice: 'Machine-learning alerts are advisory.',
  ...over,
})

describe('ML page', () => {
  it('says plainly when no model exists', async () => {
    server.use(
      http.get('*/api/v1/ml/status', () =>
        HttpResponse.json(status({ model: null, last_run: null })),
      ),
    )
    renderApp('/ml', { signedInAs: 'viewer' })
    expect(await screen.findByText('No model trained yet')).toBeVisible()
    expect(screen.getByText(/No run since this server started/)).toBeVisible()
  })

  it('labels synthetic metrics as simulated and shows what is unavailable', async () => {
    server.use(http.get('*/api/v1/ml/status', () => HttpResponse.json(status())))
    renderApp('/ml', { signedInAs: 'viewer' })
    expect(await screen.findByText(/Computed on SIMULATED data/)).toBeVisible()
    expect(screen.getAllByText('Simulated data').length).toBeGreaterThan(0)
    expect(screen.getByText(/74\.0% \(95% range 60–84%\)/)).toBeVisible() // precision, with its uncertainty
    expect(screen.getByText(/few attack windows/)).toBeVisible()
    expect(screen.getByText(/not a measurement/)).toBeVisible()
    expect(screen.getByText(/unavailable until 20 alerts are judged/)).toBeVisible()
    const table = screen.getByRole('table', { name: /by simulated scenario/ })
    expect(within(table).getByText('low and slow')).toBeVisible()
    expect(within(table).getByText(/50\.0% \(95% range 19–81%\)/)).toBeVisible()
  })

  it('shows unlabelled-data metrics as unavailable, never as zero', async () => {
    const stored = {
      ...model,
      training_data_kind: 'stored_events',
      evaluation: {
        data_kind: 'stored_events',
        notice: 'Precision and recall are unavailable: no ground truth exists.',
        metrics: {
          precision: null,
          recall: null,
          false_positive_rate: null,
          holdout_alert_rate: 0.012,
        },
      },
    }
    server.use(http.get('*/api/v1/ml/status', () => HttpResponse.json(status({ model: stored }))))
    renderApp('/ml', { signedInAs: 'viewer' })
    expect(await screen.findByText(/no ground truth exists/)).toBeVisible()
    expect(screen.getAllByText('Unavailable').length).toBeGreaterThanOrEqual(3)
    expect(screen.queryByText('0.0%')).not.toBeInTheDocument()
  })

  it('explains each failure status without blaming the rules', async () => {
    server.use(
      http.get('*/api/v1/ml/status', () =>
        HttpResponse.json(status({ last_run: { ...run, status: 'model_error' } })),
      ),
    )
    renderApp('/ml', { signedInAs: 'viewer' })
    expect(await screen.findByText(/rule detection is unaffected/)).toBeVisible()
  })

  it('lets only an admin start a run, and the run starts in the background', async () => {
    let started = 0
    server.use(
      http.get('*/api/v1/ml/status', () => HttpResponse.json(status())),
      http.post('*/api/v1/ml/run', () => {
        started += 1
        return HttpResponse.json({ status: 'started' }, { status: 202 })
      }),
    )
    const user = userEvent.setup()
    renderApp('/ml', { signedInAs: 'admin' })
    await user.click(await screen.findByRole('button', { name: 'Run scoring now' }))
    expect(await screen.findByText('Scoring started in the background.')).toBeVisible()
    expect(started).toBe(1)
  })

  it.each(['viewer', 'analyst'] as Role[])('hides the run button from a %s', async (role) => {
    server.use(http.get('*/api/v1/ml/status', () => HttpResponse.json(status())))
    renderApp('/ml', { signedInAs: role })
    await screen.findByText(/Active model/)
    expect(screen.queryByRole('button', { name: 'Run scoring now' })).not.toBeInTheDocument()
  })

  it('does not offer a run when scoring is disabled', async () => {
    server.use(http.get('*/api/v1/ml/status', () => HttpResponse.json(status({ enabled: false }))))
    renderApp('/ml', { signedInAs: 'admin' })
    expect(await screen.findByText(/switched off/)).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Run scoring now' })).not.toBeInTheDocument()
  })
})

const mlAlert = () =>
  makeAlertDetail({
    id: ID,
    source: 'ml',
    rule_key: 'ml.anomaly',
    rule_name: 'ML anomaly (Isolation Forest)',
    title: 'Unusual activity pattern from 203.0.113.9',
    mitre: [],
    mitre_unmapped_reason: 'A statistical outlier is not a technique.',
    ml: {
      model_version: 'if-20261201t090000z-abcd1234',
      anomaly_score: 0.71,
      threshold: 0.648,
      training_data_kind: 'synthetic',
      window_start: '2026-12-01T09:00:00Z',
      window_end: '2026-12-01T09:15:00Z',
      contributions: [
        {
          feature: 'failure_ratio',
          label: 'share of failed authentications',
          value: 0.97,
          baseline: 0.05,
          z: 18,
          direction: 'higher',
        },
      ],
      explanation:
        'Compared with the training baseline: share of failed authentications is higher than usual.',
      explanation_note:
        'The listed measures are a baseline comparison, not an exact account of the model.',
    },
  })

async function openMlAlert(role: Role) {
  mockSession(role)
  server.use(
    http.get(`*/api/v1/alerts/${ID}`, () => HttpResponse.json(mlAlert())),
    http.get(`*/api/v1/alerts/${ID}/history`, () => HttpResponse.json(page([]))),
    http.get('*/api/v1/ml/status', () => HttpResponse.json(status())),
  )
  const user = userEvent.setup()
  renderApp(`/alerts/${ID}`, { signedInAs: role })
  await screen.findByRole('heading', { name: 'Why the model flagged this' })
  return user
}

describe('ML alert detail', () => {
  it('explains the alert in plain words with score, model and data kind', async () => {
    await openMlAlert('viewer')
    expect(screen.getByText(/share of failed authentications is higher than usual/)).toBeVisible()
    expect(screen.getByText(/0\.710 \(alert threshold 0\.648\)/)).toBeVisible()
    expect(screen.getByText('if-20261201t090000z-abcd1234')).toBeVisible()
    expect(screen.getByText(/a simulation, not real attacks/)).toBeVisible()
    expect(screen.getByText(/not an exact account/)).toBeVisible()
    expect(screen.getByText('ML · advisory')).toBeVisible()
  })

  it('records an analyst verdict and says it does not change the model', async () => {
    let body: unknown
    const user = await openMlAlert('analyst')
    server.use(
      http.put(`*/api/v1/alerts/${ID}/ml-feedback`, async ({ request }) => {
        body = await request.json()
        return HttpResponse.json({
          alert_id: ID,
          verdict: 'false_positive',
          note: null,
          by: 'ann',
          updated_at: '2026-12-01T10:00:00Z',
        })
      }),
    )
    await user.click(screen.getByRole('button', { name: 'False alarm' }))
    expect(await screen.findByText(/does not change the model/)).toBeVisible()
    await waitFor(() => {
      expect(body).toEqual({ verdict: 'false_positive' })
    })
  })

  it('shows a plain-language error if the verdict cannot be saved', async () => {
    const user = await openMlAlert('analyst')
    server.use(
      http.put(`*/api/v1/alerts/${ID}/ml-feedback`, () =>
        HttpResponse.json({ type: 't', title: 'Conflict', status: 409 }, { status: 409 }),
      ),
    )
    await user.click(screen.getByRole('button', { name: 'Real activity' }))
    expect(await screen.findByRole('alert')).toBeVisible()
  })

  it('gives viewers the explanation but no feedback buttons', async () => {
    await openMlAlert('viewer')
    expect(screen.queryByRole('button', { name: 'False alarm' })).not.toBeInTheDocument()
  })

  it('shows no ML panel on a rule alert', async () => {
    mockSession('analyst')
    server.use(
      http.get(`*/api/v1/alerts/${ID}`, () => HttpResponse.json(makeAlertDetail({ id: ID }))),
      http.get(`*/api/v1/alerts/${ID}/history`, () => HttpResponse.json(page([]))),
    )
    renderApp(`/alerts/${ID}`, { signedInAs: 'analyst' })
    await screen.findByRole('heading', { name: /Repeated failed logins/ })
    expect(screen.queryByText('Why the model flagged this')).not.toBeInTheDocument()
  })
})

describe('alert list', () => {
  it('marks ML alerts so analysts can tell them from rule alerts', async () => {
    server.use(
      http.get('*/api/v1/alerts', () =>
        HttpResponse.json(
          page([
            makeAlert({ id: '1'.repeat(24), title: 'Rule one' }),
            makeAlert({
              id: '2'.repeat(24),
              title: 'Model one',
              source: 'ml',
              rule_key: 'ml.anomaly',
            }),
          ]),
        ),
      ),
      http.get('*/api/v1/users/assignable', () => HttpResponse.json({ items: [] })),
    )
    renderApp('/alerts', { signedInAs: 'analyst' })
    const rule = (await screen.findByText('Rule one')).closest('td')
    const ml = screen.getByText('Model one').closest('td')
    expect(within(rule as HTMLElement).queryByText(/^ML ·/)).not.toBeInTheDocument()
    expect(within(ml as HTMLElement).getByText(/ML · ml\.anomaly/)).toBeVisible()
  })
})
