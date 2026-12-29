import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';
import { describe, expect, it } from 'vitest';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const specPath = path.resolve(__dirname, '../../../../packages/contracts/openapi/sentriq-v1.yaml');
const migrationPath = path.resolve(__dirname, '../../../../db/migrations/00015_create_autonomous_turns.sql');

function loadSpec() {
  return yaml.load(fs.readFileSync(specPath, 'utf8'));
}

describe('E7-T03-2 OpenAPI Sync (API-01) — Autonomous Turns Contract', () => {
  it('parses cleanly with zero duplicate operationIds and zero broken local $ref targets', () => {
    const doc = loadSpec();
    expect(doc.openapi).toBe('3.1.0');

    const opIds = new Set();
    const methods = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head'];
    for (const [p, item] of Object.entries(doc.paths)) {
      for (const m of methods) {
        const op = item[m];
        if (!op) continue;
        if (op.operationId) {
          expect(opIds.has(op.operationId), `duplicate operationId ${op.operationId} on ${m} ${p}`).toBe(false);
          opIds.add(op.operationId);
        }
      }
    }
    expect(opIds.size).toBeGreaterThanOrEqual(8);

    const checkRefs = (node, loc) => {
      if (!node || typeof node !== 'object') return;
      if (typeof node.$ref === 'string' && node.$ref.startsWith('#/')) {
        const parts = node.$ref.slice(2).split('/');
        let cur = doc;
        for (const part of parts) {
          expect(cur && typeof cur === 'object' && part in cur, `broken $ref ${node.$ref} at ${loc}`).toBe(true);
          cur = cur[part];
        }
      }
      for (const [k, v] of Object.entries(node)) {
        checkRefs(v, `${loc}.${k}`);
      }
    };
    checkRefs(doc, 'root');
  });

  it('keeps autonomous turn enums strictly aligned with migration 00015 and E7-T03 scope', () => {
    const doc = loadSpec();
    const migSQL = fs.readFileSync(migrationPath, 'utf8');

    const turnStates = doc.components.schemas.TurnState.enum ?? [];
    expect(turnStates).toEqual(['OBSERVED', 'CMD_ISSUED', 'APPLIED', 'BLOCKED', 'ENVELOPE_STOP', 'FAILED']);
    for (const st of turnStates) {
      expect(migSQL).toContain(`'${st}'`);
    }

    const agents = doc.components.schemas.AutonomousAgentName.enum ?? [];
    expect(agents).toEqual(['orchestrator', 'qa_agent', 'automation_agent']);
    expect(agents).not.toContain('security_agent');
    expect(agents).not.toContain('source_audit_agent');
    expect(agents).not.toContain('reporting_agent');

    const actions = doc.components.schemas.TurnCommandAction.enum ?? [];
    expect(actions).toEqual(['goto', 'click', 'fill', 'select', 'press', 'expand_ui', 'assert', 'capture_state', 'authenticate', 'stop']);
    for (const a of actions) {
      expect(migSQL).toContain(`'${a}'`);
    }

    expect(doc.components.schemas.TurnVerificationStatus.enum).toEqual([
      'VERIFIED',
      'RETRYABLE_MISMATCH',
      'ENVELOPE_REJECTED',
      'BARRIER_BLOCKED',
      'FAILED',
    ]);
  });

  it('isolates internal-only turn routes behind workerBearerAuth and keeps public QA routes read-only without secret fields', () => {
    const doc = loadSpec();

    const internalOps = [
      ['post', '/internal/executions/{executionId}/turns/observations'],
      ['post', '/internal/executions/{executionId}/turns/commands'],
      ['get', '/internal/executions/{executionId}/turns/{seq}/command'],
      ['post', '/internal/executions/{executionId}/turns/{seq}/result'],
    ];
    for (const [m, p] of internalOps) {
      const op = doc.paths[p]?.[m];
      expect(op, `missing ${m} ${p}`).toBeDefined();
      expect(op?.security).toEqual([{ workerBearerAuth: [] }]);
    }

    const publicReadOps = [
      ['get', '/executions/{executionId}/turns'],
      ['get', '/executions/{executionId}/turns/recovery'],
      ['get', '/executions/{executionId}/turns/{seq}'],
    ];
    for (const [m, p] of publicReadOps) {
      const op = doc.paths[p]?.[m];
      expect(op, `missing ${m} ${p}`).toBeDefined();
      expect(op?.security).toBeUndefined();
      expect(op?.responses).toHaveProperty('401');
      expect(op?.responses).toHaveProperty('403');
      expect(op?.responses).toHaveProperty('404');
    }

    for (const reqName of [
      'SubmitTurnObservationRequest',
      'IssueTurnCommandRequest',
      'SubmitTurnResultRequest',
      'GenerateTestCasesRequest',
    ]) {
      expect(doc.components.schemas[reqName]?.additionalProperties, `${reqName} must reject unknown fields`).toBe(false);
    }

    for (const sName of ['AutonomousTurn', 'AutonomousTurnDetail', 'AutonomousTurnCommandResponse', 'AutonomousTurnRecoveryStatus']) {
      const props = Object.keys(doc.components.schemas[sName]?.properties ?? {});
      for (const forbidden of ['value', 'value_ref', 'api_key', 'password', 'container_id']) {
        expect(props, `${sName} must not expose ${forbidden}`).not.toContain(forbidden);
      }
    }
  });
});
