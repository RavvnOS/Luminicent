import './ProductionReport.css'

const isRecord = (value) => value !== null && typeof value === 'object' && !Array.isArray(value)
const safeText = (value, fallback = '') =>
  typeof value === 'string' || typeof value === 'number' ? String(value) : fallback
const unsupportedCheckIds = new Set([
  'owasp_top_10',
  'dynamic_vulnerability_testing',
  'exploit_verification'
])

export default function ProductionReport({ report }) {
  if (!report) return null
  if (!isRecord(report)) {
    return <p role="alert">Invalid report payload. Security coverage is indeterminate.</p>
  }

  const rawIssues = Array.isArray(report.issues) ? report.issues : []
  const issues = rawIssues.filter(isRecord)
  const malformedIssues = !Array.isArray(report.issues) || issues.length !== rawIssues.length ||
    issues.some((issue) => typeof issue.checkId !== 'string')
  const scan = isRecord(report.scan) ? report.scan : null
  const malformedCoverageObject = scan !== null &&
    Object.prototype.hasOwnProperty.call(scan, 'coverage') && !isRecord(scan.coverage)
  const coverageMetadata = isRecord(scan?.coverage) ? scan.coverage : null
  const issueCountsByCheck = new Map()
  issues.forEach((issue) => {
    if (typeof issue.checkId === 'string') {
      issueCountsByCheck.set(issue.checkId, (issueCountsByCheck.get(issue.checkId) || 0) + 1)
    }
  })
  const rawChecks = Array.isArray(scan?.checks) ? scan.checks : []
  const legacyReport = !scan || !Array.isArray(scan.checks)
  const coverageStatuses = ['completed', 'partial', 'skipped', 'unsupported', 'failed']
  const legacyStatusAliases = {
    passed: 'completed',
    findings: 'completed',
    incomplete: 'partial',
    not_performed: 'skipped'
  }
  const checkIds = new Set()
  const checks = rawChecks.map((rawCheck, index) => {
    const check = isRecord(rawCheck) ? rawCheck : {}
    const rawStatus = check.status
    const statusAlias = typeof rawStatus === 'string' &&
      Object.prototype.hasOwnProperty.call(legacyStatusAliases, rawStatus)
      ? legacyStatusAliases[rawStatus]
      : undefined
    let status = coverageStatuses.includes(rawStatus)
      ? rawStatus
      : statusAlias || 'invalid'
    const id = typeof check.id === 'string' ? check.id : ''
    const duplicateId = Boolean(id && checkIds.has(id))
    if (id) checkIds.add(id)
    const issueCount = id ? issueCountsByCheck.get(id) || 0 : 0
    const declaredFindingCount = check.findingCount
    const invalidFindingCount = declaredFindingCount !== undefined &&
      (!Number.isInteger(declaredFindingCount) || declaredFindingCount < 0 ||
        declaredFindingCount !== issueCount)
    if (!isRecord(rawCheck) || !id || duplicateId || invalidFindingCount ||
      unsupportedCheckIds.has(id) && status !== 'unsupported' ||
      ['skipped', 'unsupported'].includes(status) && issueCount > 0 ||
      rawStatus === 'passed' && issueCount > 0 ||
      rawStatus === 'findings' && issueCount === 0) {
      status = 'invalid'
    }
    return { ...check, id: id || `invalid-check-${index}`, status, issueCount, key: `${id || 'invalid-check'}-${index}` }
  })
  const coverage = {
    completed: 0,
    partial: 0,
    skipped: 0,
    unsupported: 0,
    failed: 0,
    invalid: 0
  }
  checks.forEach((check) => {
    coverage[check.status] += 1
  })
  const computedCoverageStatus = checks.length > 0 &&
    checks.every((check) => check.status === 'completed') ? 'completed' : 'partial'
  const declaredCounts = coverageMetadata?.counts
  const countsMismatch = declaredCounts !== undefined &&
    (!isRecord(declaredCounts) || coverageStatuses.some((status) =>
      !Number.isSafeInteger(declaredCounts[status]) || declaredCounts[status] !== coverage[status]
    ))
  const checkCountMismatch = coverageMetadata?.checkCount !== undefined &&
    (!Number.isSafeInteger(coverageMetadata.checkCount) ||
      coverageMetadata.checkCount !== checks.length)
  const reportedCategories = coverageMetadata?.categories
  let categoryMetadataMismatch = reportedCategories !== undefined &&
    (!Array.isArray(reportedCategories) || reportedCategories.some((category) =>
      !isRecord(category) || !Array.isArray(category.checks) ||
      category.checks.some((id) => typeof id !== 'string')
    ))
  if (!categoryMetadataMismatch && Array.isArray(reportedCategories)) {
    const categoryMemberships = new Map()
    reportedCategories.forEach((category) => {
      category.checks.forEach((id) => {
        categoryMemberships.set(id, (categoryMemberships.get(id) || 0) + 1)
      })
    })
    categoryMetadataMismatch = categoryMemberships.size !== checks.length ||
      checks.some((check) => categoryMemberships.get(check.id) !== 1)
  }
  const statusMismatch = scan?.status !== undefined && scan.status !== computedCoverageStatus ||
    coverageMetadata?.status !== undefined &&
      coverageMetadata.status !== computedCoverageStatus
  const coverageMetadataInconsistent = malformedCoverageObject || countsMismatch ||
    checkCountMismatch || categoryMetadataMismatch || statusMismatch
  const coverageSummaryAvailable = Boolean(coverageMetadata) &&
    scan?.status !== undefined &&
    coverageMetadata.checkCount !== undefined &&
    coverageMetadata.counts !== undefined &&
    coverageMetadata.status !== undefined
  const hasCoverageMetadata = checks.length > 0 &&
    checks.every((check) => [check.name, check.scope, check.explanation]
      .every((value) => typeof value === 'string' && value.trim().length > 0)) &&
    !malformedIssues
  const hasConsistentIssueAttribution = issues.every((issue) =>
    typeof issue.checkId === 'string' && checks.some((check) =>
      check.id === issue.checkId && ['completed', 'partial', 'failed'].includes(check.status)
    )
  )
  const hasIncompleteChecks = checks.some(({ status }) =>
    ['failed', 'skipped', 'unsupported', 'partial', 'invalid'].includes(status)
  )
  const scanMetadataValid = typeof scan?.findingsDetected === 'boolean' &&
    Number.isInteger(scan?.findingCount) &&
    scan.findingCount === issues.length &&
    scan.findingsDetected === (issues.length > 0) &&
    hasConsistentIssueAttribution &&
    [...issueCountsByCheck.values()].reduce((sum, count) => sum + count, 0) === issues.length
  const findingsPresent = issues.length > 0 || scan?.findingsDetected === true
  const recommendations = Array.isArray(report.recommendations)
    ? report.recommendations.filter((recommendation) =>
      typeof recommendation === 'string' || typeof recommendation === 'number')
    : []
  const assessmentIsPartial = computedCoverageStatus !== 'completed' ||
    hasIncompleteChecks || !hasCoverageMetadata || coverageMetadataInconsistent ||
    !scanMetadataValid
  const assessment = assessmentIsPartial
    ? `${findingsPresent ? 'Findings were reported. ' : ''}${legacyReport ? 'Legacy report: coverage metadata is unavailable. ' : ''}Partial or indeterminate result: checks may have failed, been skipped, be unsupported, or have invalid/missing coverage details. No findings in performed checks does not establish that the application is secure.`
    : findingsPresent
      ? 'Checks completed with findings. Review the reported issues; a completed scan does not establish that the application is secure.'
      : safeText(report.scan?.assessment,
      'Checks completed within their stated scopes. No findings does not establish that the application is secure.'
    )

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'Critical':
        return '#ff4444'
      case 'High':
        return '#ff9800'
      case 'Medium':
        return '#ffc107'
      case 'Low':
        return '#4caf50'
      default:
        return '#9e9e9e'
    }
  }

  const getSeverityBgColor = (severity) => {
    switch (severity) {
      case 'Critical':
        return '#ffebee'
      case 'High':
        return '#fff3e0'
      case 'Medium':
        return '#fffde7'
      case 'Low':
        return '#e8f5e9'
      default:
        return '#f5f5f5'
    }
  }

  const getScoreColor = (score) => {
    if (score >= 80) return '#4caf50'
    if (score >= 60) return '#ffc107'
    if (score >= 40) return '#ff9800'
    return '#ff4444'
  }

  return (
    <div className="production-report">
      <h2>📊 Production Readiness Report</h2>
      
      <div className="report-header">
        <div className="score-box">
          <div className="score-circle" style={{ borderColor: getScoreColor(report.score) }}>
            <div className="score-value" style={{ color: getScoreColor(report.score) }}>
              {Number.isFinite(report.score) ? report.score : 'N/A'}
            </div>
            <div className="score-label">Score</div>
          </div>
        </div>
        
        <div className="status-info">
          <div className="status-badge" style={{ 
            backgroundColor: assessmentIsPartial
              ? '#8a5a00'
              : findingsPresent ? '#8a3030'
                : report.status === 'PASS' ? '#4caf50' : '#ff4444',
            color: 'white'
          }}>
            {assessmentIsPartial
              ? 'PARTIAL / INDETERMINATE'
              : findingsPresent ? 'FINDINGS REPORTED' : safeText(report.status, 'Unknown status')}
          </div>
          <p className="total-issues">
            {issues.length} issue{issues.length !== 1 ? 's' : ''} found
          </p>
          <p className="total-issues">
            Overall assessment: {assessmentIsPartial
              ? 'Partial'
              : findingsPresent ? 'Findings reported' : 'Checks completed'}
          </p>
          <p className="coverage-assessment" role={assessmentIsPartial ? 'alert' : 'status'}>
            {assessment}
          </p>
        </div>
      </div>

      <section className="report-section coverage-summary" aria-labelledby="coverage-heading">
        <h3 id="coverage-heading">Security check coverage</h3>
        <p className="coverage-limitation">
          This report summarizes only the checks listed below. It is not a complete security assessment.
        </p>
        <dl className="coverage-counts">
          {[
            ['Checks in inventory', checks.length],
            ['Completed', coverage.completed],
            ['Partial', coverage.partial],
            ['Skipped', coverage.skipped],
            ['Unsupported', coverage.unsupported],
            ['Failed', coverage.failed],
            ...(coverage.invalid ? [['Invalid or missing records', coverage.invalid]] : [])
          ].map(([label, count]) => (
            <div className="coverage-count" key={label}>
              <dt>{label}</dt>
              <dd>{count}</dd>
            </div>
          ))}
        </dl>
        {checks.length === 0 ? (
          <p role="alert">
            {legacyReport
              ? 'Legacy report: check coverage metadata is unavailable. This report must not be interpreted as clean.'
              : 'Coverage metadata is missing. This report must not be interpreted as clean.'}
          </p>
        ) : (
          <>
            {!coverageSummaryAvailable && (
              <p className="coverage-fallback" role="status">
                Coverage summary metadata is unavailable; totals are derived from the checks listed here.
              </p>
            )}
            {coverageMetadataInconsistent && (
              <p role="alert">
                Coverage summary metadata disagrees with the listed checks. Displayed totals are derived from the check inventory; the overall result is indeterminate.
              </p>
            )}
            <ul className="coverage-checks">
            {checks.map((check) => {
              const findings = issues.filter((issue) => issue.checkId === check.id)
              return (
                <li
                  className={`coverage-check ${check.status === 'completed' && findings.length > 0
                    ? 'coverage-check-findings'
                    : `coverage-check-${check.status}`}`}
                  key={check.key}
                >
                  <div className="coverage-check-heading">
                    <strong>{safeText(check.name, check.id || 'Unnamed check')}</strong>
                    <span className="coverage-check-status">Status: {check.status}</span>
                  </div>
                    <p><strong>Scope:</strong> {safeText(check.scope, 'Scope metadata was not provided.')}</p>
                    <p>{safeText(check.explanation, 'Explanation metadata was not provided.')}</p>
                  {findings.length > 0 && (
                    <ul>
                      {findings.map((issue, index) => (
                        <li key={`${issue.title || 'finding'}-${index}`}>
                            {safeText(issue.title, 'Finding')}: {safeText(issue.description, 'Details unavailable.')}
                        </li>
                      ))}
                    </ul>
                  )}
                </li>
              )
            })}
            </ul>
          </>
        )}
      </section>

      {isRecord(report.docker) && Object.keys(report.docker).length > 0 && (
        <div className="report-section">
          <h3>🐳 Docker Information</h3>
          <div className="info-grid">
            {report.docker.imageId && (
              <div className="info-item">
                <span className="info-label">Image ID:</span>
                <span className="info-value">{safeText(report.docker.imageId).substring(0, 20)}...</span>
              </div>
            )}
            {report.docker.sizeMB && (
              <div className="info-item">
                <span className="info-label">Image Size:</span>
                <span className="info-value">{safeText(report.docker.sizeMB, 'Unknown')} MB</span>
              </div>
            )}
            {report.docker.created && (
              <div className="info-item">
                <span className="info-label">Created:</span>
                <span className="info-value">{new Date(safeText(report.docker.created)).toLocaleDateString()}</span>
              </div>
            )}
          </div>
        </div>
      )}

      {isRecord(report.runtime) && Object.keys(report.runtime).length > 0 && (
        <div className="report-section">
          <h3>⚙️ Runtime Information</h3>
          <div className="info-grid">
            {report.runtime.status && (
              <div className="info-item">
                <span className="info-label">Status:</span>
                <span className="info-value">{safeText(report.runtime.status, 'Unknown')}</span>
              </div>
            )}
            {report.runtime.running !== undefined && (
              <div className="info-item">
                <span className="info-label">Running:</span>
                <span className="info-value">{typeof report.runtime.running === 'boolean'
                  ? report.runtime.running ? 'Yes' : 'No'
                  : 'Unknown'}</span>
              </div>
            )}
          </div>
        </div>
      )}

      {issues.length > 0 && (
        <div className="report-section">
          <h3>⚠️ Issues Found ({issues.length})</h3>
          <div className="issues-list">
            {issues.map((issue, index) => (
              <div
                key={index}
                className="issue-item"
                style={{ backgroundColor: getSeverityBgColor(safeText(issue.severity)) }}
              >
                <div className="issue-header">
                  <span
                    className="issue-severity"
                    style={{ 
                      backgroundColor: getSeverityColor(safeText(issue.severity)),
                      color: 'white'
                    }}
                  >
                    {safeText(issue.severity, 'Unknown')}
                  </span>
                  <h4 className="issue-title">{safeText(issue.title, 'Untitled finding')}</h4>
                </div>
                {issue.ruleId && (
                  <p className="issue-description"><strong>Rule:</strong> {safeText(issue.ruleId)}</p>
                )}
                {issue.file && (
                  <p className="issue-description">
                    <strong>Location:</strong> {safeText(issue.file)}
                    {Number.isInteger(issue.line) && issue.line > 0 ? `:${issue.line}` : ''}
                  </p>
                )}
                {issue.evidence && (
                  <p className="issue-description">
                    <strong>Evidence:</strong> {safeText(issue.evidence, 'Redacted evidence unavailable.')}
                  </p>
                )}
                <p className="issue-description">{safeText(issue.description, 'Details unavailable.')}</p>
                {isRecord(issue.dependency) && (
                  <p className="issue-description">
                    Affected dependency: {safeText(issue.dependency.package, 'unknown')}@{safeText(issue.dependency.installedVersion, 'unknown')}
                    {' '}({safeText(issue.dependency.relationship, 'unknown')}) | Advisory: {safeText(issue.dependency.advisoryId, 'unknown')}
                    {issue.dependency.fixedVersion && (
                      <> | Fixed version: {safeText(issue.dependency.fixedVersion)}</>
                    )}
                  </p>
                )}
                {issue.recommendation && (
                  <div className="issue-recommendation">
                    <strong>💡 Fix:</strong> {safeText(issue.recommendation)}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {recommendations.length > 0 && (
        <div className="report-section">
          <h3>✅ Recommendations ({recommendations.length})</h3>
          <div className="recommendations-list">
            {recommendations.map((rec, index) => (
              <div key={index} className="recommendation-item">
                <span className="rec-number">{index + 1}</span>
                <span className="rec-text">{safeText(rec)}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {isRecord(report.project) && (
        <div className="report-section">
          <h3>📁 Project Information</h3>
          <div className="info-grid">
            {report.project.dockerfile && (
              <div className="info-item">
                <span className="info-label">Dockerfile:</span>
                <span className="info-value">✅ Present</span>
              </div>
            )}
            {report.project.dockerignore && (
              <div className="info-item">
                <span className="info-label">.dockerignore:</span>
                <span className="info-value">✅ Present</span>
              </div>
            )}
            {report.project.env !== undefined && (
              <div className="info-item">
                <span className="info-label">.env:</span>
                <span className="info-value">{report.project.env ? '✅ Present' : '❌ Missing'}</span>
              </div>
            )}
            {report.project.envExample !== undefined && (
              <div className="info-item">
                <span className="info-label">.env.example:</span>
                <span className="info-value">{report.project.envExample ? '✅ Present' : '❌ Missing'}</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
