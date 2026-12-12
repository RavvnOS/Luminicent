import assert from 'node:assert/strict';
import test from 'node:test';
import {
  analyzeInfrastructureFile,
  isInfrastructureConfigurationCandidate
} from './infrastructureAnalyzer.js';

test('detects dangerous Compose privileges, host namespaces, and mounts', () => {
  const result = analyzeInfrastructureFile('compose.yaml', [
    'services:',
    '  app:',
    '    privileged: true',
    '    network_mode: host',
    '    volumes:',
    '      - /var/run/docker.sock:/var/run/docker.sock'
  ].join('\n'));

  assert.equal(result.recognized, true);
  assert.equal(result.partialReason, 'selected_infrastructure_rules_only');
  assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-COMPOSE-PRIVILEGED', line: 3 },
    { ruleId: 'LUM-IAC-COMPOSE-HOST-NAMESPACE', line: 4 },
    { ruleId: 'LUM-IAC-COMPOSE-HOST-MOUNT', line: 6 }
  ]);
});

test('ignores safe Compose settings and commented dangerous examples', () => {
  const result = analyzeInfrastructureFile('docker-compose.prod.yml', [
    'services:',
    '  app:',
    '    privileged: false',
    '    network_mode: bridge',
    '    # privileged: true',
    '    # - /:/host'
  ].join('\n'));

  assert.equal(result.recognized, true);
  assert.equal(result.partialReason, 'selected_infrastructure_rules_only');
  assert.deepEqual(result.findings, []);
});

test('detects explicit root users and mutable Docker base images', () => {
  const result = analyzeInfrastructureFile('Dockerfile.prod', [
    'FROM --platform=linux/amd64 node:latest AS build',
    'FROM node AS runtime',
    'USER 0:0',
    '# USER root',
    'RUN npm start'
  ].join('\n'));

  assert.equal(result.recognized, true);
  assert.deepEqual(result.findings.map(({ ruleId, line, confidence }) => ({
    ruleId,
    line,
    confidence
  })), [
    { ruleId: 'LUM-IAC-DOCKERFILE-MUTABLE-BASE', line: 1, confidence: 'Medium' },
    { ruleId: 'LUM-IAC-DOCKERFILE-MUTABLE-BASE', line: 2, confidence: 'Medium' },
    { ruleId: 'LUM-IAC-DOCKERFILE-ROOT-USER', line: 3, confidence: 'High' }
  ]);
});

test('excludes pinned, digest, scratch, variable Docker images and non-root users', () => {
  const result = analyzeInfrastructureFile('dockerfile', [
    'FROM node:22.3.0',
    'FROM registry.example:5000/team/app@sha256:0123456789abcdef',
    'FROM scratch',
    'FROM ${BASE_IMAGE}',
    'USER 10001:10001',
    '  # FROM alpine:latest'
  ].join('\n'));

  assert.equal(result.recognized, true);
  assert.deepEqual(result.findings, []);
});

test('only reports an explicit root user when it remains selected in the final stage', () => {
  const result = analyzeInfrastructureFile('Dockerfile', [
    'FROM node:22 AS build',
    'USER root',
    'RUN npm run build',
    'FROM node:22 AS runtime',
    'USER root',
    'USER app'
  ].join('\n'));

  assert.deepEqual(result.findings, []);
});

test('detects all-capabilities Compose grants but excludes scoped and dropped capabilities', () => {
  const result = analyzeInfrastructureFile('compose.yaml', [
    'services:',
    '  app:',
    '    cap_add:',
    '      - SYS_ADMIN',
    '      - ALL',
    '    cap_drop:',
    '      - ALL',
    '  worker:',
    '    cap_add: [NET_BIND_SERVICE, "ALL"]',
    '  safe:',
    '    cap_add: [NET_BIND_SERVICE]'
  ].join('\n'));

  assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-COMPOSE-CAPABILITIES-ALL', line: 5 },
    { ruleId: 'LUM-IAC-COMPOSE-CAPABILITIES-ALL', line: 9 }
  ]);
});

test('detects published SSH and RDP ports while respecting a localhost binding', () => {
  const result = analyzeInfrastructureFile('compose.yaml', [
    'services:',
    '  app:',
    '    ports:',
    '      - "22:22"',
    '      - "0.0.0.0:2345:3389/tcp"',
    '      - "127.0.0.1:22:22"',
    '      - "8080:8080"',
    '    labels:',
    '      - "22:22"'
  ].join('\n'));

  assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-COMPOSE-ADMIN-PORT', line: 4 },
    { ruleId: 'LUM-IAC-COMPOSE-ADMIN-PORT', line: 5 }
  ]);
});

test('detects long-form Compose administrative port mappings and excludes localhost', () => {
  const result = analyzeInfrastructureFile('compose.yaml', [
    'services:',
    '  app:',
    '    ports:',
    '      - target: 22',
    '        published: "2222"',
    '        protocol: tcp',
    '      - target: 3389',
    '        host_ip: "127.0.0.1"',
    '      - target: 3389',
    '        host_ip: "::"',
    '      - target: 8080',
    '        published: "8080"',
    '      # - target: 22',
    '      #   host_ip: "0.0.0.0"'
  ].join('\n'));

  assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-COMPOSE-ADMIN-PORT', line: 4 },
    { ruleId: 'LUM-IAC-COMPOSE-ADMIN-PORT', line: 9 }
  ]);
});

test('detects publicly published database ports in Compose short and long mappings', () => {
  const result = analyzeInfrastructureFile('compose.yaml', [
    'services:',
    '  database:',
    '    ports:',
    '      - "3306:3306"',
    '      - "127.0.0.1:5432:5432"',
    '      - "6379:8080"',
    '      - "8080:6379"',
    '      - "5432:5432/udp"',
    '      - "3306"',
    '      - "3306:3306/udp"',
    '  long_database:',
    '    ports:',
    '      - target: 6379',
    '        published: "6379"',
    '      - target: 5432',
    '        host_ip: "127.0.0.1"',
    '      - target: 3306',
    '        protocol: udp'
  ].join('\n'));

  assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-COMPOSE-DATABASE-PORT', line: 4 },
    { ruleId: 'LUM-IAC-COMPOSE-DATABASE-PORT', line: 7 },
    { ruleId: 'LUM-IAC-COMPOSE-DATABASE-PORT', line: 9 },
    { ruleId: 'LUM-IAC-COMPOSE-DATABASE-PORT', line: 13 }
  ]);
});

test('detects selected Kubernetes privilege and host-namespace settings', () => {
  const result = analyzeInfrastructureFile('deployment.yaml', [
    'apiVersion: apps/v1',
    'kind: Deployment',
    'spec:',
    '  template:',
    '    spec:',
    '      hostNetwork: true',
    '      containers:',
    '        - name: app',
    '          securityContext:',
    '            privileged: true',
    '            runAsUser: 0',
    '            readOnlyRootFilesystem: false',
    '            allowPrivilegeEscalation: true',
    '            capabilities:',
    '              add:',
    '                - ALL'
  ].join('\n'));

  assert.equal(result.recognized, true);
  assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-K8S-HOST-NAMESPACE', line: 6 },
    { ruleId: 'LUM-IAC-K8S-PRIVILEGED', line: 10 },
    { ruleId: 'LUM-IAC-K8S-ROOT', line: 11 },
    { ruleId: 'LUM-IAC-K8S-WRITABLE-ROOT-FILESYSTEM', line: 12 },
    { ruleId: 'LUM-IAC-K8S-PRIVILEGE-ESCALATION', line: 13 },
    { ruleId: 'LUM-IAC-K8S-CAPABILITIES-ALL', line: 16 }
  ]);
});

test('detects public Kubernetes Services and hostPort bindings with safe negatives', () => {
  const vulnerable = analyzeInfrastructureFile('service.yaml', [
    'apiVersion: v1',
    'kind: Service',
    'spec:',
    '  type: LoadBalancer',
    '  ports:',
    '    - port: 80',
  ].join('\n'));
  const hostPort = analyzeInfrastructureFile('pod.yaml', [
    'apiVersion: v1',
    'kind: Pod',
    'spec:',
    '  containers:',
    '    - name: app',
    '      image: app:1.0',
    '      ports:',
    '        - containerPort: 8080',
    '          hostPort: 8080',
  ].join('\n'));
  const safe = analyzeInfrastructureFile('service.yaml', [
    'apiVersion: v1',
    'kind: Service',
    'spec:',
    '  type: ClusterIP',
  ].join('\n'));

  assert.deepEqual(vulnerable.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-K8S-PUBLIC-SERVICE', line: 4 }
  ]);
  assert.match(vulnerable.findings[0].title, /may be externally reachable/);
  assert.match(vulnerable.findings[0].explanation, /cannot be established by this static check/);
  assert.deepEqual(hostPort.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-K8S-HOST-PORT', line: 9 }
  ]);
  assert.match(hostPort.findings[0].explanation, /hostIP.*determine external reachability/);
  assert.deepEqual(safe.findings, []);
});

test('does not report safe Kubernetes values or unrelated YAML', () => {
  const safe = analyzeInfrastructureFile('pod.yml', [
    'apiVersion: v1',
    'kind: Pod',
    'spec:',
    '  hostNetwork: false',
    '  containers:',
    '    - name: app',
    '      securityContext:',
    '        privileged: false',
    '        runAsNonRoot: true',
    '        runAsUser: 10001',
    '        readOnlyRootFilesystem: true',
    '        allowPrivilegeEscalation: false',
    '        capabilities:',
    '          drop:',
    '            - ALL'
  ].join('\n'));
  const unrelated = analyzeInfrastructureFile('settings.yml', [
    'kind: ApplicationSettings',
    'privileged: true'
  ].join('\n'));

  assert.deepEqual(safe.findings, []);
  assert.equal(unrelated.recognized, false);
  assert.deepEqual(unrelated.findings, []);
});

test('reports Kubernetes security contexts that explicitly allow root execution', () => {
  const result = analyzeInfrastructureFile('pod.yaml', [
    'apiVersion: v1',
    'kind: Pod',
    'spec:',
    '  containers:',
    '    - name: app',
    '      securityContext:',
    '        runAsNonRoot: false'
  ].join('\n'));

  assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-K8S-ROOT', line: 7 }
  ]);
});

test('detects unconfined Kubernetes seccomp profiles only in workload security contexts', () => {
  const vulnerable = analyzeInfrastructureFile('pod.yaml', [
    'apiVersion: v1',
    'kind: Pod',
    'spec:',
    '  securityContext:',
    '    seccompProfile:',
    '      type: Unconfined',
    '    appArmorProfile:',
    '      type: Unconfined'
  ].join('\n'));
  const safe = analyzeInfrastructureFile('pod.yaml', [
    'apiVersion: v1',
    'kind: Pod',
    'spec:',
    '  securityContext:',
    '    seccompProfile:',
    '      type: RuntimeDefault'
  ].join('\n'));

  assert.deepEqual(vulnerable.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-K8S-SECCOMP-UNCONFINED', line: 6 }
  ]);
  assert.deepEqual(safe.findings, []);
});

test('detects untagged and latest Kubernetes images but excludes pinned references', () => {
  const vulnerable = analyzeInfrastructureFile('deployment.yaml', [
    'apiVersion: apps/v1',
    'kind: Deployment',
    'spec:',
    '  template:',
    '    spec:',
    '      containers:',
    '        - name: latest',
    '          image: nginx:latest',
    '        - name: untagged',
    '          image: registry.example:5000/team/app',
    '        - name: pinned',
    '          image: nginx:1.27',
    '        - name: digest',
    '          image: nginx@sha256:0123456789abcdef',
    '        - name: templated',
    '          image: ${REGISTRY}/app:${TAG}'
  ].join('\n'));

  assert.deepEqual(vulnerable.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-K8S-MUTABLE-IMAGE', line: 8 },
    { ruleId: 'LUM-IAC-K8S-MUTABLE-IMAGE', line: 10 }
  ]);
});

test('detects Kubernetes hostPath mounts and excludes persistent-volume claims', () => {
  const result = analyzeInfrastructureFile('pod.yaml', [
    'apiVersion: v1',
    'kind: Pod',
    'spec:',
    '  volumes:',
    '    - name: docker-socket',
    '      hostPath:',
    '        path: /var/run/docker.sock',
    '        type: Socket',
    '    - name: durable-data',
    '      persistentVolumeClaim:',
    '        claimName: app-data',
    '  containers:',
    '    - name: app',
    '      image: example.invalid/app:1.0',
    '      # hostPath: { path: / }'
  ].join('\n'));

  assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-K8S-HOST-PATH', line: 6 }
  ]);
});

test('detects wildcard Kubernetes RBAC verbs and resources but ignores least-privilege rules', () => {
  const result = analyzeInfrastructureFile('rbac.yaml', [
    'apiVersion: rbac.authorization.k8s.io/v1',
    'kind: Role',
    'metadata:',
    '  name: broad',
    'rules:',
    '  - apiGroups: [""]',
    '    resources: ["pods"]',
    '    verbs: ["*"]',
    '---',
    'apiVersion: rbac.authorization.k8s.io/v1',
    'kind: ClusterRole',
    'metadata:',
    '  name: limited',
    'rules:',
    '  - apiGroups: [""]',
    '    resources:',
    '      - pods',
    '    verbs:',
    '      - get',
    '---',
    'apiVersion: rbac.authorization.k8s.io/v1',
    'kind: ClusterRole',
    'rules:',
    '  - apiGroups: ["*", ""]',
    '    resources: ["pods", "deployments"]',
    '    verbs: ["get", "*"]'
  ].join('\n'));

  assert.equal(result.recognized, true);
  assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-K8S-RBAC-WILDCARD', line: 8 },
    { ruleId: 'LUM-IAC-K8S-RBAC-WILDCARD', line: 24 },
    { ruleId: 'LUM-IAC-K8S-RBAC-WILDCARD', line: 26 }
  ]);
});

test('detects selected AWS Terraform public access and unencrypted storage rules', () => {
  const result = analyzeInfrastructureFile('storage.tf', [
    'resource "aws_s3_bucket_acl" "public" {',
    '  acl = "public-read"',
    '}',
    'resource "aws_s3_bucket_public_access_block" "weak" {',
    '  block_public_acls = false',
    '}',
    'resource "aws_db_instance" "database" {',
    '  storage_encrypted = false',
    '}',
    'resource "aws_ebs_volume" "unencrypted" {',
    '  encrypted = false',
    '}',
    'resource "aws_ebs_volume" "encrypted" {',
    '  encrypted = true',
    '}'
  ].join('\r\n'));

  assert.equal(result.recognized, true);
  assert.equal(result.partialReason, 'selected_infrastructure_rules_only');
  assert.deepEqual(result.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-TF-S3-PUBLIC-ACL', line: 2 },
    { ruleId: 'LUM-IAC-TF-S3-PUBLIC-ACCESS', line: 5 },
    { ruleId: 'LUM-IAC-TF-DB-UNENCRYPTED', line: 8 },
    { ruleId: 'LUM-IAC-TF-EBS-UNENCRYPTED', line: 11 }
  ]);
  for (const finding of result.findings) {
    assert.ok(finding.start >= 0);
    assert.ok(finding.end > finding.start);
    assert.equal(finding.confidence, 'High');
  }
});

test('detects publicly accessible AWS database instances and excludes private instances', () => {
  const vulnerable = analyzeInfrastructureFile('database.tf', [
    'resource "aws_db_instance" "public" {',
    '  publicly_accessible = true',
    '}'
  ].join('\n'));
  const safe = analyzeInfrastructureFile('database.tf', [
    'resource "aws_db_instance" "private" {',
    '  publicly_accessible = false',
    '  # publicly_accessible = true',
    '}'
  ].join('\n'));

  assert.deepEqual(vulnerable.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-TF-DB-PUBLIC', line: 2 }
  ]);
  assert.deepEqual(safe.findings, []);
});

test('detects potentially public Azure blob containers with qualified confidence', () => {
  const vulnerable = analyzeInfrastructureFile('storage.tf', [
    'resource "azurerm_storage_container" "documents" {',
    '  container_access_type = "blob"',
    '}'
  ].join('\n'));
  const safe = analyzeInfrastructureFile('storage.tf', [
    'resource "azurerm_storage_container" "private" {',
    '  container_access_type = "private"',
    '}'
  ].join('\n'));

  assert.deepEqual(vulnerable.findings.map(({ ruleId, line, confidence }) => ({
    ruleId,
    line,
    confidence
  })), [
    { ruleId: 'LUM-IAC-TF-AZURE-BLOB-PUBLIC', line: 2, confidence: 'Medium' }
  ]);
  assert.deepEqual(safe.findings, []);
});

test('detects unrestricted Azure NSG inbound rules and excludes scoped sources', () => {
  const vulnerable = analyzeInfrastructureFile('network.tf', [
    'resource "azurerm_network_security_rule" "admin" {',
    '  direction = "Inbound"',
    '  access = "Allow"',
    '  source_address_prefix = "*"',
    '  destination_port_range = "22"',
    '}'
  ].join('\n'));
  const safe = analyzeInfrastructureFile('network.tf', [
    'resource "azurerm_network_security_rule" "admin" {',
    '  direction = "Inbound"',
    '  access = "Allow"',
    '  source_address_prefix = "10.0.0.0/8"',
    '  destination_port_range = "22"',
    '}'
  ].join('\n'));

  assert.deepEqual(vulnerable.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-AZURE-NSG-WORLD-OPEN', line: 4 }
  ]);
  assert.deepEqual(safe.findings, []);
});

test('detects public administrative ingress only when the rule and port are associated', () => {
  const vulnerable = analyzeInfrastructureFile('network.tf', [
    'resource "aws_security_group" "admin" {',
    '  ingress {',
    '    from_port = 22',
    '    to_port = 22',
    '    cidr_blocks = ["0.0.0.0/0"]',
    '  }',
    '}'
  ].join('\n'));
  const safe = analyzeInfrastructureFile('network.tf', [
    'resource "aws_security_group" "app" {',
    '  ingress {',
    '    from_port = 8080',
    '    to_port = 8080',
    '    cidr_blocks = ["0.0.0.0/0"]',
    '  }',
    '  # ingress { from_port = 22, to_port = 22, cidr_blocks = ["0.0.0.0/0"] }',
    '}'
  ].join('\n'));

  assert.deepEqual(vulnerable.findings.map(({ ruleId }) => ruleId), [
    'LUM-IAC-TF-SSH-WORLD-OPEN'
  ]);
  assert.deepEqual(safe.findings, []);
});

test('detects public AWS database ports only when TCP range and internet source are associated', () => {
  const vulnerable = analyzeInfrastructureFile('database-ingress.tf', [
    'resource "aws_security_group" "mysql" {',
    '  ingress {',
    '    from_port = 3306',
    '    to_port = 3306',
    '    protocol = "tcp"',
    '    cidr_blocks = ["0.0.0.0/0"]',
    '  }',
    '}',
    'resource "aws_security_group_rule" "postgres" {',
    '  type = "ingress"',
    '  from_port = 5000',
    '  to_port = 5500',
    '  protocol = "tcp"',
    '  cidr_blocks = ["0.0.0.0/0"]',
    '}',
    'resource "aws_vpc_security_group_ingress_rule" "mongo" {',
    '  from_port = 27017',
    '  to_port = 27017',
    '  ip_protocol = "tcp"',
    '  cidr_ipv6 = "::/0"',
    '}'
  ].join('\n'));
  const safe = analyzeInfrastructureFile('database-ingress.tf', [
    'resource "aws_security_group" "private_mysql" {',
    '  ingress {',
    '    from_port = 3306',
    '    to_port = 3306',
    '    protocol = "tcp"',
    '    cidr_blocks = ["10.0.0.0/8"]',
    '  }',
    '}',
    'resource "aws_security_group_rule" "web" {',
    '  type = "ingress"',
    '  from_port = 443',
    '  to_port = 443',
    '  protocol = "tcp"',
    '  cidr_blocks = ["0.0.0.0/0"]',
    '}',
    'resource "aws_vpc_security_group_ingress_rule" "udp" {',
    '  from_port = 5432',
    '  to_port = 5432',
    '  ip_protocol = "udp"',
    '  cidr_ipv4 = "0.0.0.0/0"',
    '}'
  ].join('\n'));

  assert.deepEqual(vulnerable.findings.map(({ ruleId, line }) => ({ ruleId, line })), [
    { ruleId: 'LUM-IAC-TF-DATABASE-WORLD-OPEN', line: 6 },
    { ruleId: 'LUM-IAC-TF-DATABASE-WORLD-OPEN', line: 14 },
    { ruleId: 'LUM-IAC-TF-DATABASE-WORLD-OPEN', line: 20 }
  ]);
  assert.deepEqual(safe.findings, []);
});

test('detects unrestricted public Terraform ingress across legacy and current AWS resources', () => {
  const vulnerable = analyzeInfrastructureFile('network.tf', [
    'resource "aws_security_group" "all_protocols" {',
    '  ingress {',
    '    protocol = "-1"',
    '    cidr_blocks = ["0.0.0.0/0"]',
    '  }',
    '}',
    'resource "aws_vpc_security_group_ingress_rule" "ipv6_all" {',
    '  ip_protocol = "-1"',
    '  cidr_ipv6 = "::/0"',
    '}'
  ].join('\n'));
  const safe = analyzeInfrastructureFile('network.tf', [
    'resource "aws_security_group_rule" "egress" {',
    '  type = "egress"',
    '  protocol = "-1"',
    '  cidr_blocks = ["0.0.0.0/0"]',
    '}',
    'resource "aws_vpc_security_group_ingress_rule" "https" {',
    '  ip_protocol = "tcp"',
    '  from_port = 443',
    '  to_port = 443',
    '  cidr_ipv4 = "0.0.0.0/0"',
    '}'
  ].join('\n'));

  assert.deepEqual(vulnerable.findings.map(({ ruleId }) => ruleId), [
    'LUM-IAC-TF-ALL-PORTS-WORLD-OPEN',
    'LUM-IAC-TF-ALL-PORTS-WORLD-OPEN'
  ]);
  assert.deepEqual(safe.findings, []);
});

test('analyzes selected Terraform JSON resource settings with safe negatives', () => {
  const result = analyzeInfrastructureFile('main.tf.json', JSON.stringify({
    resource: {
      wrapper: {
        nested: {
          aws_db_instance: {
            exposed: { storage_encrypted: true }
          }
        }
      },
      aws_db_instance: {
        exposed: {
          storage_encrypted: false,
          publicly_accessible: true
        },
        private: {
          storage_encrypted: true,
          publicly_accessible: false
        }
      },
      aws_s3_bucket_acl: {
        public_bucket: { acl: 'public-read' },
        private_bucket: { acl: 'private' }
      }
    }
  }, null, 2));

  assert.deepEqual(result.findings.map(({ ruleId }) => ruleId), [
    'LUM-IAC-TF-DB-UNENCRYPTED',
    'LUM-IAC-TF-DB-PUBLIC',
    'LUM-IAC-TF-S3-PUBLIC-ACL'
  ]);
  assert.ok(result.findings.every((finding) =>
    Number.isInteger(finding.start) &&
    finding.end > finding.start &&
    typeof finding.evidence === 'string' &&
    finding.evidence.length > 0
  ));
  assert.equal(result.partialReason, 'selected_infrastructure_rules_only');
});

test('reports malformed and unsupported infrastructure inputs as partial', () => {
  const malformed = analyzeInfrastructureFile('broken.tf', [
    'resource "aws_db_instance" "db" {',
    '  storage_encrypted = false'
  ].join('\n'));
  const terraformJson = analyzeInfrastructureFile('main.tf.json', '{"resource":{}}');
  const malformedTerraformJson = analyzeInfrastructureFile('broken.tf.json', '{"resource":');
  const oversized = analyzeInfrastructureFile('compose.yml', ' '.repeat(1024 * 1024 + 1));

  assert.equal(malformed.partialReason, 'malformed_terraform_block');
  assert.deepEqual(malformed.findings, []);
  assert.equal(terraformJson.partialReason, 'selected_infrastructure_rules_only');
  assert.equal(malformedTerraformJson.partialReason, 'malformed_terraform_json');
  assert.deepEqual(malformedTerraformJson.findings, []);
  assert.equal(oversized.partialReason, 'infrastructure_file_size_limit_exceeded');
  assert.deepEqual(oversized.findings, []);
});

test('identifies bounded infrastructure configuration candidates', () => {
  assert.equal(isInfrastructureConfigurationCandidate('Dockerfile'), true);
  assert.equal(isInfrastructureConfigurationCandidate('containers/Dockerfile.prod'), true);
  assert.equal(isInfrastructureConfigurationCandidate('compose.prod.yaml'), true);
  assert.equal(isInfrastructureConfigurationCandidate('cluster/deployment.yml'), true);
  assert.equal(isInfrastructureConfigurationCandidate('infra/main.tf'), true);
  assert.equal(isInfrastructureConfigurationCandidate('infra/main.tf.json'), true);
  assert.equal(isInfrastructureConfigurationCandidate('src/index.js'), false);
});

test('rejects non-text analyzer inputs explicitly', () => {
  assert.throws(() => analyzeInfrastructureFile('compose.yml', null), TypeError);
  assert.throws(() => analyzeInfrastructureFile(null, 'services: {}'), TypeError);
});
