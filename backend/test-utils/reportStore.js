import { randomUUID } from 'node:crypto';
import { isReportIntegrityMetadata } from '../utils/reportIntegrity.js';

export const createInMemoryReportStore = ({
  retentionSeconds = 30 * 24 * 60 * 60,
  maxReportsPerOwner = 50,
  now = Date.now
} = {}) => {
  const records = new Map();
  const scans = new Set();
  const isExpired = (record) => Date.parse(record.expiresAt) <= now();

  return {
    records,
    async create(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input)) {
        throw new TypeError('Invalid report creation request');
      }
      const ownerId = String(input.ownerId);
      if (!isReportIntegrityMetadata(input.integrity)) {
        throw new TypeError('Invalid report creation request');
      }
      const scanKey = `${ownerId}:${input.scanId}`;
      if (scans.has(scanKey)) {
        throw Object.assign(new Error('A report already exists for this scan'), {
          code: 'REPORT_SCAN_CONFLICT'
        });
      }
      const ownerReports = [...records.values()].filter((record) =>
        record.ownerId === ownerId && !isExpired(record)
      );
      if (ownerReports.length >= maxReportsPerOwner) {
        throw Object.assign(new Error('Report retention capacity reached'), {
          code: 'REPORT_CAPACITY'
        });
      }
      const createdTime = now();
      const record = {
        version: 1,
        id: randomUUID(),
        ownerId,
        scanId: input.scanId,
        source: input.source,
        status: 'completed',
        schemaVersion: input.report.schemaVersion ?? null,
        displayName: input.displayName ?? null,
        createdAt: new Date(createdTime).toISOString(),
        expiresAt: new Date(createdTime + retentionSeconds * 1000).toISOString(),
        integrity: structuredClone(input.integrity),
        report: structuredClone(input.report)
      };
      records.set(record.id, record);
      scans.add(scanKey);
      return structuredClone(record);
    },
    async get(id, ownerId) {
      const record = records.get(id);
      if (!record || record.ownerId !== String(ownerId) || isExpired(record)) return null;
      return structuredClone(record);
    },
    async list(ownerId, { limit = 20, offset = 0 } = {}) {
      const visible = [...records.values()]
        .filter((record) => record.ownerId === String(ownerId) && !isExpired(record))
        .sort((left, right) =>
          Date.parse(right.createdAt) - Date.parse(left.createdAt) ||
          right.id.localeCompare(left.id)
        );
      return {
        reports: visible.slice(offset, offset + limit).map((record) => {
          return {
            reportId: record.id,
            source: record.source,
            status: record.status,
            schemaVersion: record.schemaVersion,
            displayName: record.displayName,
            createdAt: record.createdAt,
            expiresAt: record.expiresAt
          };
        }),
        total: visible.length,
        limit,
        offset
      };
    },
    async delete(id, ownerId) {
      const record = records.get(id);
      if (!record || record.ownerId !== String(ownerId) || isExpired(record)) return false;
      records.delete(id);
      scans.delete(`${record.ownerId}:${record.scanId}`);
      return true;
    }
  };
};
