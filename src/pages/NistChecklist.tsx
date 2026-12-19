import { useWorkbench } from '../state/WorkbenchContext'
import type { ControlStatus } from '../types'
import {
  NIST_FUNCTIONS,
  countByStatus,
  nistReadiness,
  readinessByFunction,
} from '../lib/nistPosture'

const STATUSES: ControlStatus[] = ['Implemented', 'Partial', 'Planned']

export function NistChecklist() {
  const { state, patchControl } = useWorkbench()
  const readiness = nistReadiness(state.controls)
  const byFunction = readinessByFunction(state.controls)
  const counts = countByStatus(state.controls)

  return (
    <section>
      <header className="page-head">
        <div>
          <p className="eyebrow">NIST control and compliance posture</p>
          <h1>CSF 2.0 checklist with a live readiness score</h1>
          <p className="lede">
            I mark each control Implemented, Partial, or Planned and leave an evidence note. The
            score updates right away and stays in localStorage so a refresh does not wipe the work.
          </p>
        </div>
        <div className="score-chip">
          <span>Readiness</span>
          <strong>{readiness}%</strong>
        </div>
      </header>

      <div className="kpi-grid compact">
        <article className="kpi">
          <span>Implemented</span>
          <strong>{counts.Implemented}</strong>
        </article>
        <article className="kpi">
          <span>Partial</span>
          <strong>{counts.Partial}</strong>
        </article>
        <article className="kpi">
          <span>Planned</span>
          <strong>{counts.Planned}</strong>
        </article>
      </div>

      {NIST_FUNCTIONS.map((fn) => (
        <article className="panel" key={fn}>
          <div className="panel-head">
            <h2>{fn}</h2>
            <span>{byFunction[fn]}% ready</span>
          </div>
          <div className="control-list">
            {state.controls
              .filter((control) => control.function === fn)
              .map((control) => (
                <div className="control" key={control.id}>
                  <div>
                    <strong>
                      {control.id} {control.title}
                    </strong>
                    <p>{control.description}</p>
                  </div>
                  <div className="status-toggles">
                    {STATUSES.map((status) => (
                      <button
                        key={status}
                        type="button"
                        className={control.status === status ? 'active' : 'secondary'}
                        onClick={() => patchControl(control.id, { status })}
                      >
                        {status}
                      </button>
                    ))}
                  </div>
                  <label>
                    Evidence notes
                    <textarea
                      rows={2}
                      value={control.evidence}
                      onChange={(event) => patchControl(control.id, { evidence: event.target.value })}
                    />
                  </label>
                </div>
              ))}
          </div>
        </article>
      ))}
    </section>
  )
}
