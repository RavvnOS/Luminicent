import path from 'node:path';

const COMPOSE_FILE_PATTERN = /^(?:docker-compose|compose)(?:\.[^.]+)?\.ya?ml$/i;
const DOCKERFILE_PATTERN = /^dockerfile(?:\..*)?$/i;
const KUBERNETES_WORKLOAD_PATTERN =
  /^\s*kind\s*:\s*(?:Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob|ReplicaSet)\s*(?:#.*)?$/im;
const KUBERNETES_RBAC_PATTERN =
  /^\s*kind\s*:\s*(?:Role|ClusterRole)\s*(?:#.*)?$/im;
const KUBERNETES_SERVICE_PATTERN =
  /^\s*kind\s*:\s*Service\s*(?:#.*)?$/im;
const TERRAFORM_JSON_PATTERN = /\.tf\.json$/i;
const MAX_INFRASTRUCTURE_FILE_BYTES = 1024 * 1024;

const RULES = Object.freeze({
  composePrivileged: {
    ruleId: 'LUM-IAC-COMPOSE-PRIVILEGED',
    severity: 'High',
    title: 'Privileged Compose service',
    explanation: 'A Compose service explicitly requests privileged container mode.',
    remediation: 'Remove privileged mode and grant only the specific capabilities the service requires.',
    cwe: ['CWE-250']
  },
  composeHostNamespace: {
    ruleId: 'LUM-IAC-COMPOSE-HOST-NAMESPACE',
    severity: 'High',
    title: 'Compose service shares a host namespace',
    explanation: 'A Compose service explicitly shares a host network, process, or IPC namespace.',
    remediation: 'Use an isolated container namespace unless host sharing is essential and formally reviewed.',
    cwe: ['CWE-668']
  },
  composeHostMount: {
    ruleId: 'LUM-IAC-COMPOSE-HOST-MOUNT',
    severity: 'High',
    title: 'Compose service mounts a sensitive host path',
    explanation: 'A Compose volume exposes the Docker socket or the host root filesystem to a service.',
    remediation: 'Remove the sensitive host mount or replace it with a narrowly scoped, read-only path.',
    cwe: ['CWE-250', 'CWE-668']
  },
  composeAllCapabilities: {
    ruleId: 'LUM-IAC-COMPOSE-CAPABILITIES-ALL',
    severity: 'High',
    title: 'Compose service adds all Linux capabilities',
    explanation: 'A Compose service explicitly adds the ALL Linux capability set.',
    remediation: 'Remove ALL and allowlist only the specific Linux capabilities required.',
    cwe: ['CWE-250']
  },
  composeExposedAdminPort: {
    ruleId: 'LUM-IAC-COMPOSE-ADMIN-PORT',
    severity: 'High',
    title: 'Compose publishes an administrative container port',
    explanation: 'A Compose short-form port mapping publishes SSH or RDP on the host default or wildcard interface.',
    remediation: 'Avoid publishing administrative ports or bind them only to an approved private interface.',
    cwe: ['CWE-284']
  },
  composeExposedDatabasePort: {
    ruleId: 'LUM-IAC-COMPOSE-DATABASE-PORT',
    severity: 'High',
    title: 'Compose publishes a database container port',
    explanation: 'A Compose port mapping exposes a commonly used database TCP port on a host default or wildcard interface.',
    remediation: 'Avoid publishing database ports or bind them only to an approved private interface.',
    cwe: ['CWE-284']
  },
  dockerfileRootUser: {
    ruleId: 'LUM-IAC-DOCKERFILE-ROOT-USER',
    severity: 'High',
    title: 'Docker image explicitly runs as root',
    explanation: 'A Dockerfile explicitly selects UID 0 or the root account for subsequent runtime instructions.',
    remediation: 'Create and select a dedicated non-root user for the application process.',
    cwe: ['CWE-250']
  },
  dockerfileMutableBaseImage: {
    ruleId: 'LUM-IAC-DOCKERFILE-MUTABLE-BASE',
    severity: 'Medium',
    title: 'Docker base image uses a mutable tag',
    explanation: 'A Dockerfile references an untagged or latest-tagged base image, so the image contents can change without a source change.',
    remediation: 'Pin the base image to a reviewed version or immutable digest and update it through a controlled process.',
    cwe: ['CWE-829']
  },
  kubernetesPrivileged: {
    ruleId: 'LUM-IAC-K8S-PRIVILEGED',
    severity: 'High',
    title: 'Kubernetes container is privileged',
    explanation: 'A Kubernetes workload explicitly enables privileged container mode.',
    remediation: 'Disable privileged mode and grant only the specific capabilities the container requires.',
    cwe: ['CWE-250']
  },
  kubernetesRoot: {
    ruleId: 'LUM-IAC-K8S-ROOT',
    severity: 'High',
    title: 'Kubernetes workload runs as root',
    explanation: 'A Kubernetes security context explicitly selects UID 0 or allows the process to run as root.',
    remediation: 'Set runAsNonRoot: true and use a dedicated non-root runAsUser value.',
    cwe: ['CWE-250']
  },
  kubernetesWritableRootFilesystem: {
    ruleId: 'LUM-IAC-K8S-WRITABLE-ROOT-FILESYSTEM',
    severity: 'Medium',
    title: 'Kubernetes container allows writes to its root filesystem',
    explanation: 'A Kubernetes container security context explicitly disables the read-only root filesystem.',
    remediation: 'Set readOnlyRootFilesystem: true and provide narrowly scoped writable volumes where the application requires them.',
    cwe: ['CWE-732']
  },
  kubernetesPrivilegeEscalation: {
    ruleId: 'LUM-IAC-K8S-PRIVILEGE-ESCALATION',
    severity: 'High',
    title: 'Kubernetes privilege escalation is allowed',
    explanation: 'A Kubernetes security context explicitly permits privilege escalation.',
    remediation: 'Set allowPrivilegeEscalation: false unless a documented workload requirement prevents it.',
    cwe: ['CWE-250']
  },
  kubernetesUnconfinedSeccomp: {
    ruleId: 'LUM-IAC-K8S-SECCOMP-UNCONFINED',
    severity: 'High',
    title: 'Kubernetes workload disables seccomp confinement',
    explanation: 'A Kubernetes seccomp profile is explicitly set to Unconfined for a workload.',
    remediation: 'Use RuntimeDefault or a reviewed Localhost seccomp profile to restrict system calls.',
    cwe: ['CWE-693']
  },
  kubernetesMutableImage: {
    ruleId: 'LUM-IAC-K8S-MUTABLE-IMAGE',
    severity: 'Medium',
    title: 'Kubernetes workload uses a mutable image reference',
    explanation: 'A Kubernetes container image is untagged or uses the mutable latest tag.',
    remediation: 'Pin the image to a reviewed version or immutable digest and update it through a controlled process.',
    cwe: ['CWE-829']
  },
  kubernetesHostNamespace: {
    ruleId: 'LUM-IAC-K8S-HOST-NAMESPACE',
    severity: 'High',
    title: 'Kubernetes workload uses a host namespace',
    explanation: 'A Kubernetes workload explicitly shares a host network, process, or IPC namespace.',
    remediation: 'Disable host namespace sharing unless the workload has a documented operational need.',
    cwe: ['CWE-668']
  },
  kubernetesHostPath: {
    ruleId: 'LUM-IAC-K8S-HOST-PATH',
    severity: 'High',
    title: 'Kubernetes workload mounts a host path',
    explanation: 'A Kubernetes workload explicitly mounts a path from the node filesystem into a container.',
    remediation: 'Prefer a persistent volume or CSI-backed volume; if hostPath is required, restrict the path and mount it read-only.',
    cwe: ['CWE-668']
  },
  kubernetesAllCapabilities: {
    ruleId: 'LUM-IAC-K8S-CAPABILITIES-ALL',
    severity: 'High',
    title: 'Kubernetes workload adds all Linux capabilities',
    explanation: 'A Kubernetes container explicitly adds the ALL capability set.',
    remediation: 'Remove ALL and allowlist only the specific Linux capabilities required.',
    cwe: ['CWE-250']
  },
  kubernetesWildcardRbac: {
    ruleId: 'LUM-IAC-K8S-RBAC-WILDCARD',
    severity: 'High',
    title: 'Kubernetes RBAC grants wildcard permissions',
    explanation: 'A Kubernetes Role or ClusterRole explicitly grants wildcard API groups, verbs, resources, or non-resource URLs.',
    remediation: 'Replace wildcard permissions with the minimum required verbs and resources.',
    cwe: ['CWE-732']
  },
  kubernetesPublicService: {
    ruleId: 'LUM-IAC-K8S-PUBLIC-SERVICE',
    severity: 'High',
    title: 'Kubernetes Service may be externally reachable',
    explanation: 'A Kubernetes Service uses LoadBalancer or NodePort exposure, or declares external IPs. Actual public reachability depends on cluster and network configuration and cannot be established by this static check.',
    remediation: 'Use a private Service or ingress, restrict source ranges, and expose only approved public endpoints.',
    cwe: ['CWE-284']
  },
  kubernetesHostPort: {
    ruleId: 'LUM-IAC-K8S-HOST-PORT',
    severity: 'High',
    title: 'Kubernetes container binds a host port',
    explanation: 'A container declares hostPort, binding the container port on the host. hostIP, node networking, and network policy determine external reachability.',
    remediation: 'Avoid hostPort unless required for node-level integration; prefer ClusterIP Services and tightly scoped network policies.',
    cwe: ['CWE-284']
  },
  terraformPublicAcl: {
    ruleId: 'LUM-IAC-TF-S3-PUBLIC-ACL',
    severity: 'High',
    title: 'Terraform configures a public S3 ACL',
    explanation: 'An AWS S3 bucket ACL is explicitly configured for public read access.',
    remediation: 'Use a private ACL and enforce S3 Block Public Access unless public access is explicitly required.',
    cwe: ['CWE-732']
  },
  terraformPublicAccess: {
    ruleId: 'LUM-IAC-TF-S3-PUBLIC-ACCESS',
    severity: 'High',
    title: 'Terraform disables an S3 public access control',
    explanation: 'An AWS S3 public access block explicitly disables one or more protective controls.',
    remediation: 'Enable all S3 public access block controls and review any intentional public exposure.',
    cwe: ['CWE-732']
  },
  terraformWorldOpenAdmin: {
    ruleId: 'LUM-IAC-TF-SSH-WORLD-OPEN',
    severity: 'High',
    title: 'Terraform exposes administrative ports to the internet',
    explanation: 'An AWS ingress rule allows SSH or RDP from 0.0.0.0/0.',
    remediation: 'Restrict administrative ingress to approved, narrow source CIDR ranges.',
    cwe: ['CWE-284']
  },
  terraformWorldOpenAllPorts: {
    ruleId: 'LUM-IAC-TF-ALL-PORTS-WORLD-OPEN',
    severity: 'High',
    title: 'Terraform exposes all protocols to the internet',
    explanation: 'An AWS ingress rule allows every protocol from an unrestricted IPv4 or IPv6 source.',
    remediation: 'Restrict ingress to the required protocols and narrow approved source CIDR ranges.',
    cwe: ['CWE-284']
  },
  terraformWorldOpenDatabase: {
    ruleId: 'LUM-IAC-TF-DATABASE-WORLD-OPEN',
    severity: 'High',
    title: 'Terraform exposes a database service to the internet',
    explanation: 'An AWS ingress rule allows an unrestricted public source to reach a commonly used database port over TCP.',
    remediation: 'Restrict database ingress to approved private networks or narrowly scoped trusted sources.',
    cwe: ['CWE-284']
  },
  terraformUnencryptedDatabase: {
    ruleId: 'LUM-IAC-TF-DB-UNENCRYPTED',
    severity: 'High',
    title: 'Terraform disables database storage encryption',
    explanation: 'An AWS database resource explicitly disables storage encryption.',
    remediation: 'Enable storage encryption and use an approved encryption key.',
    cwe: ['CWE-311']
  },
  terraformUnencryptedEbsVolume: {
    ruleId: 'LUM-IAC-TF-EBS-UNENCRYPTED',
    severity: 'Medium',
    title: 'Terraform disables EBS volume encryption',
    explanation: 'An AWS EBS volume explicitly disables at-rest encryption.',
    remediation: 'Enable EBS volume encryption and use an approved KMS key where required.',
    cwe: ['CWE-311']
  },
  terraformPublicDatabase: {
    ruleId: 'LUM-IAC-TF-DB-PUBLIC',
    severity: 'High',
    title: 'Terraform makes an AWS database publicly accessible',
    explanation: 'An AWS database instance explicitly enables public network accessibility.',
    remediation: 'Disable public accessibility and connect through private networking with narrowly scoped access controls.',
    cwe: ['CWE-284']
  },
  terraformPublicBlobContainer: {
    ruleId: 'LUM-IAC-TF-AZURE-BLOB-PUBLIC',
    severity: 'Medium',
    title: 'Terraform configures an Azure blob container for public access',
    explanation: 'A blob container is configured for blob or container access; anonymous reads may be possible if the storage account permits public access.',
    remediation: 'Use private container access and separately verify that the storage account disallows public blob access unless explicitly required.',
    cwe: ['CWE-284']
  },
  terraformAzureWorldOpenIngress: {
    ruleId: 'LUM-IAC-AZURE-NSG-WORLD-OPEN',
    severity: 'High',
    title: 'Azure network security rule allows unrestricted inbound access',
    explanation: 'An Azure NSG rule allows inbound traffic from an unrestricted source on an administrative or all-port destination.',
    remediation: 'Restrict source_address_prefix/source_address_prefixes to approved networks and limit destination ports.',
    cwe: ['CWE-284']
  }
});

export const isInfrastructureConfigurationCandidate = (filePath) => {
  const basename = path.basename(filePath).toLowerCase();
  return DOCKERFILE_PATTERN.test(basename) ||
    COMPOSE_FILE_PATTERN.test(basename) ||
    /\.ya?ml$/i.test(basename) ||
    /\.tf(?:\.json)?$/i.test(basename);
};

const removeYamlComment = (line) => {
  let quote = null;
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index];
    if (quote) {
      if (character === quote && line[index - 1] !== '\\') quote = null;
      continue;
    }
    if (character === '"' || character === "'") {
      quote = character;
      continue;
    }
    if (character === '#' && (index === 0 || /\s/.test(line[index - 1]))) {
      return line.slice(0, index);
    }
  }
  return line;
};

const splitLinesWithOffsets = (content) => {
  const lines = [];
  const offsets = [];
  let start = 0;
  for (const match of content.matchAll(/\r\n|\n|\r/g)) {
    offsets.push(start);
    lines.push(content.slice(start, match.index));
    start = match.index + match[0].length;
  }
  offsets.push(start);
  lines.push(content.slice(start));
  return { lines, offsets };
};

const lineInfo = (content, lineOffsets, lineIndex, startInLine, length) => {
  const start = lineOffsets[lineIndex] + startInLine;
  return {
    line: lineIndex + 1,
    start,
    end: start + Math.max(1, length),
    evidence: content.slice(start, Math.min(content.length, start + Math.max(length, 1))).trim().slice(0, 200)
  };
};

const collectKubernetesRbacFindings = (content) => {
  const { lines, offsets: lineOffsets } = splitLinesWithOffsets(content);
  const findings = [];
  let currentKind = null;
  let rulesIndent = null;
  let pendingKey = null;
  let pendingIndent = null;
  const addFinding = (lineIndex, line) => {
    findings.push({
      ...RULES.kubernetesWildcardRbac,
      ...lineInfo(content, lineOffsets, lineIndex, line.index, line[0].length),
      confidence: 'High'
    });
  };

  for (let index = 0; index < lines.length; index += 1) {
    const line = removeYamlComment(lines[index]);
    if (/^\s*---\s*$/.test(line)) {
      currentKind = null;
      rulesIndent = null;
      pendingKey = null;
      pendingIndent = null;
      continue;
    }
    const kind = /^\s*kind\s*:\s*["']?(Role|ClusterRole)["']?\s*$/i.exec(line);
    if (kind) currentKind = kind[1].toLowerCase();
    if (currentKind !== 'role' && currentKind !== 'clusterrole') continue;

    const indentation = line.length - line.trimStart().length;
    const rules = /^\s*rules\s*:\s*$/.exec(line);
    if (rules) {
      rulesIndent = indentation;
      pendingKey = null;
      pendingIndent = null;
      continue;
    }
    if (rulesIndent === null) continue;
    if (!line.trim()) continue;
    if (indentation <= rulesIndent) {
      rulesIndent = null;
      pendingKey = null;
      pendingIndent = null;
      continue;
    }
    if (pendingKey && indentation <= pendingIndent) {
      pendingKey = null;
      pendingIndent = null;
    }

    const field = /^\s*(?:-\s*)?(apiGroups|resources|verbs|nonResourceURLs)\s*:\s*(.*)$/i.exec(line);
    if (field) {
      const value = field[2].trim();
      if (/(?:^|[\[,]\s*)["']?\*["']?(?=\s*(?:,|\]|$))/.test(value)) {
        addFinding(index, field);
      } else if (!value) {
        pendingKey = field[1].toLowerCase();
        pendingIndent = indentation;
      }
      continue;
    }
    if (pendingKey &&
        indentation > pendingIndent &&
        /^\s*-\s*["']?\*["']?\s*$/.test(line)) {
      const wildcard = /-\s*["']?\*["']?/.exec(line);
      if (wildcard) addFinding(index, wildcard);
      pendingKey = null;
      pendingIndent = null;
    }
  }
  return findings;
};

const collectYamlFindings = (fileName, content, kind) => {
  const { lines, offsets: lineOffsets } = splitLinesWithOffsets(content);
  const findings = [];
  const analyzeKubernetesWorkload =
    kind === 'kubernetes' && (
      KUBERNETES_WORKLOAD_PATTERN.test(content) ||
      KUBERNETES_SERVICE_PATTERN.test(content)
    );
  let composeCapabilitiesIndent = null;
  let composePortsIndent = null;
  let seccompProfileIndent = null;
  let longPortMapping = null;
  const flushLongPortMapping = () => {
    if (!longPortMapping) {
      longPortMapping = null;
      return;
    }
    const isAdminPort = [22, 3389].includes(longPortMapping.target);
    const isDatabasePort = longPortMapping.protocol === 'tcp' &&
      DATABASE_PORTS.has(longPortMapping.target);
    if (!isAdminPort && !isDatabasePort) {
      longPortMapping = null;
      return;
    }
    const hostIp = longPortMapping.hostIp?.toLowerCase();
    if (!hostIp || ['0.0.0.0', '::', '[::]'].includes(hostIp)) {
      const evidenceLine = longPortMapping.targetLine ?? longPortMapping.startLine;
      const line = removeYamlComment(lines[evidenceLine]);
      const match = isAdminPort
        ? /\btarget\s*:\s*["']?(?:22|3389)["']?/i.exec(line) || /^\s*-\s*/.exec(line)
        : /\btarget\s*:\s*["']?(?:1433|1521|3306|5432|5439|6379|27017)["']?/i.exec(line);
      if (match) {
        findings.push({
          ...(isAdminPort ? RULES.composeExposedAdminPort : RULES.composeExposedDatabasePort),
          ...lineInfo(content, lineOffsets, evidenceLine, match.index, match[0].length),
          confidence: 'High'
        });
      }
    }
    longPortMapping = null;
  };
  const shortPortMappingExposesDatabase = (line) => {
    const match = /^\s*-\s*["']?(.+?)["']?\s*$/.exec(line);
    if (!match) return false;
    const [mapping, protocol = 'tcp'] = match[1].split('/');
    if (protocol.toLowerCase() !== 'tcp') return false;
    let hostIp = null;
    let components;
    const ipv6Host = /^\[([^\]]+)\]:(.+)$/.exec(mapping);
    if (ipv6Host) {
      hostIp = ipv6Host[1].toLowerCase();
      components = ipv6Host[2].split(':');
    } else {
      components = mapping.split(':');
      if (components.length === 3) hostIp = components.shift().toLowerCase();
    }
    if (components.length < 1 || components.length > 2 ||
        (hostIp && !['0.0.0.0', '::', '[::]'].includes(hostIp))) {
      return false;
    }
    const target = components[components.length - 1].match(/^(\d{1,5})(?:-(\d{1,5}))?$/);
    if (!target) return false;
    const start = Number(target[1]);
    const end = Number(target[2] || target[1]);
    return [...DATABASE_PORTS].some((port) => start <= port && end >= port);
  };
  const addLineFinding = (lineIndex, pattern, rule) => {
    const line = removeYamlComment(lines[lineIndex]);
    const match = pattern.exec(line);
    if (!match) return;
    findings.push({
      ...RULES[rule],
      ...lineInfo(content, lineOffsets, lineIndex, match.index, match[0].length),
      confidence: 'High'
    });
  };
  const booleanPattern = (key, value = 'true') =>
    new RegExp(`^\\s*${key}\\s*:\\s*(?:${value}|["']${value}["'])\\s*$`, 'i');

  for (let index = 0; index < lines.length; index += 1) {
    if (kind === 'compose') {
      const cleanLine = removeYamlComment(lines[index]);
      const indentation = cleanLine.length - cleanLine.trimStart().length;
      if (composeCapabilitiesIndent !== null && cleanLine.trim() &&
          indentation <= composeCapabilitiesIndent) {
        composeCapabilitiesIndent = null;
      }
      const capabilitiesDeclaration = /^\s*cap_add\s*:\s*(.*)$/i.exec(cleanLine);
      if (capabilitiesDeclaration) {
        composeCapabilitiesIndent = indentation;
        const allCapability = /(?:^|[\[,]\s*)["']?ALL["']?(?=\s*(?:,|\]|$))/i.exec(
          capabilitiesDeclaration[1]
        );
        if (allCapability) {
          findings.push({
            ...RULES.composeAllCapabilities,
            ...lineInfo(
              content,
              lineOffsets,
              index,
              capabilitiesDeclaration.index,
              capabilitiesDeclaration[0].length
            ),
            confidence: 'High'
          });
        }
      } else if (composeCapabilitiesIndent !== null &&
          indentation > composeCapabilitiesIndent) {
        const allCapability = /^\s*-\s*["']?ALL["']?\s*$/i.exec(cleanLine);
        if (allCapability) {
          findings.push({
            ...RULES.composeAllCapabilities,
            ...lineInfo(content, lineOffsets, index, allCapability.index, allCapability[0].length),
            confidence: 'High'
          });
        }
      }
      if (composePortsIndent !== null && cleanLine.trim() &&
          indentation <= composePortsIndent) {
        composePortsIndent = null;
      }
      const portsDeclaration = /^\s*ports\s*:\s*$/i.test(cleanLine);
      if (portsDeclaration) {
        flushLongPortMapping();
        composePortsIndent = indentation;
      } else if (composePortsIndent !== null) {
        const listItem = /^\s*-\s*(.*)$/.exec(cleanLine);
        if (listItem) {
          flushLongPortMapping();
          longPortMapping = {
            startLine: index,
            indent: indentation,
            target: null,
            targetLine: null,
            hostIp: null,
            protocol: 'tcp'
          };
          const firstField = listItem[1].trim();
          const firstFieldMatch = /^(target|host_ip|protocol)\s*:\s*["']?([^"']+)["']?\s*$/i.exec(firstField);
          if (firstFieldMatch) {
            if (firstFieldMatch[1].toLowerCase() === 'target') {
              longPortMapping.target = Number(firstFieldMatch[2]);
              longPortMapping.targetLine = index;
            } else if (firstFieldMatch[1].toLowerCase() === 'protocol') {
              longPortMapping.protocol = firstFieldMatch[2].trim().toLowerCase();
            } else {
              longPortMapping.hostIp = firstFieldMatch[2].trim();
            }
          }
        } else if (longPortMapping && indentation > longPortMapping.indent) {
          const field = /^\s*(target|host_ip|protocol)\s*:\s*["']?([^"']+)["']?\s*$/i.exec(cleanLine);
          if (field) {
            if (field[1].toLowerCase() === 'target') {
              longPortMapping.target = Number(field[2]);
              longPortMapping.targetLine = index;
            } else if (field[1].toLowerCase() === 'protocol') {
              longPortMapping.protocol = field[2].trim().toLowerCase();
            } else {
              longPortMapping.hostIp = field[2].trim();
            }
          }
        } else if (longPortMapping) {
          flushLongPortMapping();
        }

        const adminPort = /^\s*-\s*["']?(?:(?:0\.0\.0\.0|\[::\]|::):)?\d{1,5}:(22|3389)(?:\/tcp)?["']?\s*$/i.exec(cleanLine);
        if (adminPort) {
          findings.push({
            ...RULES.composeExposedAdminPort,
            ...lineInfo(content, lineOffsets, index, 0, cleanLine.length),
            confidence: 'High'
          });
        }
        if (shortPortMappingExposesDatabase(cleanLine)) {
          findings.push({
            ...RULES.composeExposedDatabasePort,
            ...lineInfo(content, lineOffsets, index, 0, cleanLine.length),
            confidence: 'High'
          });
        }
      } else {
        flushLongPortMapping();
      }
      addLineFinding(index, booleanPattern('privileged'), 'composePrivileged');
      for (const key of ['network_mode', 'pid', 'ipc']) {
        addLineFinding(
          index,
          new RegExp(`^\\s*${key}\\s*:\\s*["']?host["']?\\s*$`, 'i'),
          'composeHostNamespace'
        );
      }
      if (/^\s*-\s*["']?(?:\/var\/run\/docker\.sock|\/run\/docker\.sock)\s*:/i.test(cleanLine) ||
          /^\s*-\s*["']?\/\s*:\s*\/[^"'\s]+/i.test(cleanLine)) {
        const match = /^\s*-\s*["']?.+/.exec(cleanLine);
        if (match) {
          findings.push({
            ...RULES.composeHostMount,
            ...lineInfo(content, lineOffsets, index, match.index, match[0].length),
            confidence: 'High'
          });
        }
      }
      continue;
    }

    if (!analyzeKubernetesWorkload) continue;
    const cleanLine = removeYamlComment(lines[index]);
    const indentation = cleanLine.length - cleanLine.trimStart().length;
    if (KUBERNETES_SERVICE_PATTERN.test(content)) {
      const publicType = /^\s*type\s*:\s*["']?(?:LoadBalancer|NodePort)["']?\s*$/i.exec(cleanLine);
      if (publicType) {
        findings.push({
          ...RULES.kubernetesPublicService,
          ...lineInfo(content, lineOffsets, index, publicType.index, publicType[0].length),
          confidence: 'High'
        });
      }
      if (/^\s*-\s*(?:["']?\*["']?|["']?0\.0\.0\.0["']?|["']?[0-9a-fA-F:]+\/0["']?)\s*$/i.test(cleanLine)) {
        const externalIp = /^\s*-\s*(.+?)\s*$/.exec(cleanLine);
        if (externalIp) {
          findings.push({
            ...RULES.kubernetesPublicService,
            ...lineInfo(content, lineOffsets, index, externalIp.index, externalIp[0].length),
            confidence: 'High'
          });
        }
      }
    }
    addLineFinding(index, /^\s*hostPort\s*:\s*(?!0\b)\d+\s*$/i, 'kubernetesHostPort');
    if (seccompProfileIndent !== null && cleanLine.trim() &&
        indentation <= seccompProfileIndent) {
      seccompProfileIndent = null;
    }
    if (/^\s*seccompProfile\s*:\s*$/i.test(cleanLine)) {
      seccompProfileIndent = indentation;
    } else if (seccompProfileIndent !== null &&
        indentation > seccompProfileIndent) {
      const unconfined = /^\s*type\s*:\s*["']?Unconfined["']?\s*$/i.exec(cleanLine);
      if (unconfined) {
        findings.push({
          ...RULES.kubernetesUnconfinedSeccomp,
          ...lineInfo(content, lineOffsets, index, unconfined.index, unconfined[0].length),
          confidence: 'High'
        });
      }
    }
    const image = /^\s*image\s*:\s*["']?([^"'\s]+)["']?\s*$/i.exec(cleanLine);
    if (image && !image[1].includes('$') && !image[1].includes('@sha256:')) {
      const lastSlash = image[1].lastIndexOf('/');
      const lastColon = image[1].lastIndexOf(':');
      const tag = lastColon > lastSlash ? image[1].slice(lastColon + 1) : null;
      if (!tag || tag.toLowerCase() === 'latest') {
        findings.push({
          ...RULES.kubernetesMutableImage,
          ...lineInfo(content, lineOffsets, index, image.index, image[0].length),
          confidence: 'Medium'
        });
      }
    }
    addLineFinding(index, booleanPattern('privileged'), 'kubernetesPrivileged');
    addLineFinding(index, booleanPattern('runAsUser', '0'), 'kubernetesRoot');
    addLineFinding(index, booleanPattern('runAsNonRoot', 'false'), 'kubernetesRoot');
    addLineFinding(
      index,
      booleanPattern('readOnlyRootFilesystem', 'false'),
      'kubernetesWritableRootFilesystem'
    );
    addLineFinding(
      index,
      booleanPattern('allowPrivilegeEscalation'),
      'kubernetesPrivilegeEscalation'
    );
    addLineFinding(
      index,
      /^\s*hostPath\s*:\s*(?:\{[^}]*\})?\s*$/i,
      'kubernetesHostPath'
    );
    for (const key of ['hostNetwork', 'hostPID', 'hostIPC']) {
      addLineFinding(index, booleanPattern(key), 'kubernetesHostNamespace');
    }
  }

  if (kind === 'compose') flushLongPortMapping();

  if (kind === 'kubernetes') {
    if (KUBERNETES_RBAC_PATTERN.test(content)) {
      findings.push(...collectKubernetesRbacFindings(content));
    }
  }

  if (kind === 'kubernetes' && analyzeKubernetesWorkload) {
    let capabilitiesIndent = null;
    let addIndent = null;
    for (let index = 0; index < lines.length; index += 1) {
      const line = removeYamlComment(lines[index]);
      const indentation = line.length - line.trimStart().length;
      if (/^\s*capabilities\s*:\s*$/.test(line)) {
        capabilitiesIndent = indentation;
        addIndent = null;
        continue;
      }
      if (capabilitiesIndent === null || !line.trim()) continue;
      if (indentation <= capabilitiesIndent) {
        capabilitiesIndent = null;
        addIndent = null;
        continue;
      }
      if (/^\s*add\s*:\s*(?:\[\s*["']?ALL["']?\s*\]|["']?ALL["']?)\s*$/i.test(line)) {
        const match = /\badd\s*:.*/i.exec(line);
        if (match) {
          findings.push({
            ...RULES.kubernetesAllCapabilities,
            ...lineInfo(content, lineOffsets, index, match.index, match[0].length),
            confidence: 'High'
          });
        }
        addIndent = indentation;
        continue;
      }
      if (/^\s*add\s*:\s*$/.test(line)) {
        addIndent = indentation;
        continue;
      }
      if (addIndent !== null && indentation > addIndent &&
          /^\s*-\s*["']?ALL["']?\s*$/i.test(line)) {
        const match = /-\s*["']?ALL["']?/i.exec(line);
        if (match) {
          findings.push({
            ...RULES.kubernetesAllCapabilities,
            ...lineInfo(content, lineOffsets, index, match.index, match[0].length),
            confidence: 'High'
          });
        }
      }
    }
  }

  return findings;
};

const collectDockerfileFindings = (content) => {
  const { lines, offsets } = splitLinesWithOffsets(content);
  const findings = [];
  let finalStageUser = null;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (/^\s*#/.test(line)) continue;
    const from = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i.exec(line);
    if (from) {
      finalStageUser = null;
      const image = from[1];
      if (image !== 'scratch' && !image.startsWith('$') && !image.includes('@sha256:')) {
        const lastSlash = image.lastIndexOf('/');
        const lastColon = image.lastIndexOf(':');
        const tag = lastColon > lastSlash ? image.slice(lastColon + 1) : null;
        if (!tag || tag.toLowerCase() === 'latest') {
          findings.push({
            ...RULES.dockerfileMutableBaseImage,
            ...lineInfo(content, offsets, index, from.index, from[0].length),
            confidence: 'Medium'
          });
        }
      }
      continue;
    }
    const user = /^\s*USER\s+(\S+)/i.exec(line);
    if (user) {
      finalStageUser = {
        index,
        start: user.index,
        length: user[0].length,
        identity: user[1].split(':', 1)[0]
      };
    }
  }
  if (finalStageUser && /^(?:root|0)$/i.test(finalStageUser.identity)) {
    findings.push({
      ...RULES.dockerfileRootUser,
      ...lineInfo(
        content,
        offsets,
        finalStageUser.index,
        finalStageUser.start,
        finalStageUser.length
      ),
      confidence: 'High'
    });
  }
  return findings;
};

const stripHclComment = (line) => {
  let quoted = false;
  let escaped = false;
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index];
    if (quoted) {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === '"') quoted = false;
      continue;
    }
    if (character === '"') quoted = true;
    else if (character === '#' || (character === '/' && line[index + 1] === '/')) {
      return line.slice(0, index);
    }
  }
  return line;
};

const matchingBrace = (content, openIndex) => {
  let depth = 0;
  let quoted = false;
  let escaped = false;
  let lineComment = false;
  let blockComment = false;
  for (let index = openIndex; index < content.length; index += 1) {
    const character = content[index];
    const next = content[index + 1];
    if (lineComment) {
      if (character === '\n') lineComment = false;
      continue;
    }
    if (blockComment) {
      if (character === '*' && next === '/') {
        blockComment = false;
        index += 1;
      }
      continue;
    }
    if (quoted) {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === '"') quoted = false;
      continue;
    }
    if (character === '"') {
      quoted = true;
      continue;
    }
    if (character === '#' || (character === '/' && next === '/')) {
      lineComment = true;
      if (character === '/') index += 1;
      continue;
    }
    if (character === '/' && next === '*') {
      blockComment = true;
      index += 1;
      continue;
    }
    if (character === '{') depth += 1;
    else if (character === '}' && --depth === 0) return index;
  }
  return -1;
};

const findAttribute = (content, attribute, valuePattern) => {
  const { lines, offsets } = splitLinesWithOffsets(content);
  for (let index = 0; index < lines.length; index += 1) {
    const cleanLine = stripHclComment(lines[index]);
    const match = new RegExp(`^\\s*${attribute}\\s*=\\s*${valuePattern}\\s*$`, 'i').exec(cleanLine);
    if (match) {
      const startInLine = match[0].search(/\S/);
      return {
        offset: offsets[index] + startInLine,
        length: match[0].trim().length,
        line: index + 1,
        evidence: match[0].trim().slice(0, 200)
      };
    }
  }
  return null;
};

const findInternetCidr = (content) =>
  findAttribute(content, 'cidr_blocks', '\\[[^\\]]*["\']0\\.0\\.0\\.0/0["\'][^\\]]*\\]') ||
  findAttribute(content, 'ipv6_cidr_blocks', '\\[[^\\]]*["\']::/0["\'][^\\]]*\\]') ||
  findAttribute(content, 'cidr_ipv4', '["\']?0\\.0\\.0\\.0/0["\']?') ||
  findAttribute(content, 'cidr_ipv6', '["\']?::/0["\']?');

const findAzurePublicSource = (content) =>
  findAttribute(content, 'source_address_prefix', '["\']?(?:\\*|0\\.0\\.0\\.0\\/0|Internet|Any)["\']?') ||
  findAttribute(content, 'source_address_prefixes', '\\[[^\\]]*(?:["\']?\\*["\']?|["\']?0\\.0\\.0\\.0\\/0["\']?|["\']?Internet["\']?|["\']?Any["\']?)[^\\]]*\\]');

const DATABASE_PORTS = new Set([1433, 1521, 3306, 5432, 5439, 6379, 27017]);

const portRangeIncludes = (from, to, ports) => {
  const start = Number(from?.evidence.split('=').at(-1));
  const end = Number(to?.evidence.split('=').at(-1));
  return Number.isSafeInteger(start) && Number.isSafeInteger(end) &&
    [...ports].some((port) => start <= port && end >= port);
};

const findJsonObjectBlock = (content, key, start = 0, end = content.length) => {
  let depth = 0;
  for (let index = start; index < end; index += 1) {
    const character = content[index];
    if (character === '"') {
      const propertyStart = index;
      let escaped = false;
      index += 1;
      while (index < end) {
        const current = content[index];
        if (escaped) escaped = false;
        else if (current === '\\') escaped = true;
        else if (current === '"') break;
        index += 1;
      }
      if (index >= end) return null;
      if (depth !== 1 || JSON.parse(content.slice(propertyStart, index + 1)) !== key) {
        continue;
      }
      let valueStart = index + 1;
      while (/\s/.test(content[valueStart] || '')) valueStart += 1;
      if (content[valueStart] !== ':') continue;
      valueStart += 1;
      while (/\s/.test(content[valueStart] || '')) valueStart += 1;
      if (content[valueStart] !== '{') continue;
      const closeIndex = matchingBrace(content, valueStart);
      return closeIndex < 0 || closeIndex >= end
        ? null
        : { start: valueStart, end: closeIndex + 1 };
    }
    if (character === '{' || character === '[') depth += 1;
    else if (character === '}' || character === ']') depth -= 1;
  }
  return null;
};

const findJsonAttribute = (content, attribute, valuePattern) => {
  const valueMatcher = new RegExp(`^(?:${valuePattern})(?=\\s*(?:[,}]|$))`);
  let depth = 0;
  for (let index = 0; index < content.length; index += 1) {
    const character = content[index];
    if (character === '"') {
      const start = index;
      let escaped = false;
      index += 1;
      while (index < content.length) {
        const current = content[index];
        if (escaped) escaped = false;
        else if (current === '\\') escaped = true;
        else if (current === '"') break;
        index += 1;
      }
      if (index >= content.length) return null;
      if (depth !== 0 || JSON.parse(content.slice(start, index + 1)) !== attribute) {
        continue;
      }
      let valueStart = index + 1;
      while (/\s/.test(content[valueStart] || '')) valueStart += 1;
      if (content[valueStart] !== ':') continue;
      valueStart += 1;
      while (/\s/.test(content[valueStart] || '')) valueStart += 1;
      const match = valueMatcher.exec(content.slice(valueStart));
      if (!match) continue;
      const length = valueStart + match[0].length - start;
      return {
        offset: start,
        length,
        evidence: content.slice(start, start + length).slice(0, 200)
      };
    }
    if (character === '{' || character === '[') depth += 1;
    else if (character === '}' || character === ']') depth -= 1;
  }
  return null;
};

const analyzeTerraformJson = (content) => {
  let document;
  try {
    document = JSON.parse(content);
  } catch {
    return { findings: [], incompleteReason: 'malformed_terraform_json' };
  }
  if (!document || typeof document !== 'object' || Array.isArray(document)) {
    return { findings: [], incompleteReason: 'malformed_terraform_json' };
  }

  const resourceBlock = findJsonObjectBlock(content, 'resource');
  if (!resourceBlock || !document.resource || typeof document.resource !== 'object') {
    return { findings: [], incompleteReason: null };
  }
  const findings = [];
  for (const [resourceType, resources] of Object.entries(document.resource)) {
    if (!resources || typeof resources !== 'object' || Array.isArray(resources)) continue;
    const typeBlock = findJsonObjectBlock(
      content,
      resourceType,
      resourceBlock.start,
      resourceBlock.end
    );
    if (!typeBlock) continue;

    for (const [resourceName, configuration] of Object.entries(resources)) {
      if (!configuration || typeof configuration !== 'object' || Array.isArray(configuration)) continue;
      const instanceBlock = findJsonObjectBlock(
        content,
        resourceName,
        typeBlock.start,
        typeBlock.end
      );
      if (!instanceBlock) continue;
      const body = content.slice(instanceBlock.start + 1, instanceBlock.end - 1);
      const add = (attribute, valuePattern, rule, confidence = 'High') => {
        const match = findJsonAttribute(body, attribute, valuePattern);
        if (!match) return;
        const start = instanceBlock.start + 1 + match.offset;
        findings.push({
          ...RULES[rule],
          line: content.slice(0, start).split('\n').length,
          start,
          end: start + Math.max(match.length, 1),
          evidence: match.evidence,
          confidence
        });
      };

      if (resourceType === 'aws_s3_bucket_acl' &&
          ['public-read', 'public-read-write'].includes(configuration.acl)) {
        add('acl', '"public-read(?:-write)?"', 'terraformPublicAcl');
      } else if (resourceType === 'aws_s3_bucket_public_access_block') {
        for (const attribute of [
          'block_public_acls',
          'block_public_policy',
          'ignore_public_acls',
          'restrict_public_buckets'
        ]) {
          if (configuration[attribute] === false) {
            add(attribute, 'false\\b', 'terraformPublicAccess');
          }
        }
      } else if (resourceType === 'aws_db_instance') {
        if (configuration.storage_encrypted === false) {
          add('storage_encrypted', 'false\\b', 'terraformUnencryptedDatabase');
        }
        if (configuration.publicly_accessible === true) {
          add('publicly_accessible', 'true\\b', 'terraformPublicDatabase');
        }
      } else if (resourceType === 'aws_ebs_volume' &&
          configuration.encrypted === false) {
        add('encrypted', 'false\\b', 'terraformUnencryptedEbsVolume');
      } else if (resourceType === 'azurerm_storage_container' &&
          ['blob', 'container'].includes(configuration.container_access_type)) {
        add(
          'container_access_type',
          '"(?:blob|container)"',
          'terraformPublicBlobContainer',
          'Medium'
        );
      } else if (resourceType === 'azurerm_network_security_rule' &&
          configuration.direction === 'Inbound' &&
          configuration.access === 'Allow') {
        const publicSource = configuration.source_address_prefix === '*' ||
          configuration.source_address_prefix === '0.0.0.0/0' ||
          configuration.source_address_prefix === 'Internet' ||
          configuration.source_address_prefix === 'Any' ||
          (Array.isArray(configuration.source_address_prefixes) &&
            configuration.source_address_prefixes.some((value) =>
              ['*', '0.0.0.0/0', 'Internet', 'Any'].includes(value)
            ));
        if (publicSource) {
          add(
            'source_address_prefix',
            '"(?:\\*|0\\.0\\.0\\.0/0|Internet|Any)"',
            'terraformAzureWorldOpenIngress'
          );
        }
      }
    }
  }
  return { findings, incompleteReason: null };
};

const analyzeTerraform = (content) => {
  const findings = [];
  let incompleteReason = /<<-?\s*[A-Za-z_][A-Za-z0-9_]*/.test(content)
    ? 'terraform_heredoc_not_supported'
    : null;
  if (incompleteReason) return { findings, incompleteReason };
  const { lines, offsets: lineOffsets } = splitLinesWithOffsets(content);
  for (let index = 0; index < lines.length; index += 1) {
    const cleanLine = stripHclComment(lines[index]);
    const declaration = /^\s*resource\s+"([^"]+)"\s+"[^"]+"\s*\{/.exec(cleanLine);
    if (!declaration) continue;
    const openIndex = lineOffsets[index] + cleanLine.indexOf('{');
    const closeIndex = matchingBrace(content, openIndex);
    if (closeIndex < 0) {
      incompleteReason = 'malformed_terraform_block';
      break;
    }
    const resourceType = declaration[1];
    const body = content.slice(openIndex + 1, closeIndex);
    const add = (attribute, valuePattern, rule, confidence = 'High') => {
      const match = findAttribute(body, attribute, valuePattern);
      if (!match) return;
      const start = openIndex + 1 + match.offset;
      findings.push({
        ...RULES[rule],
        line: content.slice(0, start).split('\n').length,
        start,
        end: start + Math.max(match.length, 1),
        evidence: match.evidence,
        confidence
      });
    };

    if (resourceType === 'aws_s3_bucket_acl') {
      add('acl', '["\']?public-read(?:-write)?["\']?', 'terraformPublicAcl');
    } else if (resourceType === 'aws_s3_bucket_public_access_block') {
      for (const attribute of [
        'block_public_acls',
        'block_public_policy',
        'ignore_public_acls',
        'restrict_public_buckets'
      ]) {
        add(attribute, 'false', 'terraformPublicAccess');
      }
    } else if (resourceType === 'aws_security_group_rule') {
      const ingress = findAttribute(body, 'type', '["\']?ingress["\']?');
      const cidr = findInternetCidr(body);
      const from = findAttribute(body, 'from_port', '\\d+');
      const to = findAttribute(body, 'to_port', '\\d+');
      const protocol = findAttribute(body, 'protocol', '["\']?-1["\']?');
      if (ingress && cidr && protocol) {
        const start = openIndex + 1 + cidr.offset;
        findings.push({
          ...RULES.terraformWorldOpenAllPorts,
          line: content.slice(0, start).split('\n').length,
          start,
          end: start + Math.max(cidr.length, 1),
          evidence: cidr.evidence,
          confidence: 'High'
        });
      } else if (ingress && cidr && from && to &&
          [22, 3389].some((port) => Number(from.evidence.split('=').at(-1)) <= port &&
            Number(to.evidence.split('=').at(-1)) >= port)) {
        const start = openIndex + 1 + cidr.offset;
        findings.push({
          ...RULES.terraformWorldOpenAdmin,
          line: content.slice(0, start).split('\n').length,
          start,
          end: start + Math.max(cidr.length, 1),
          evidence: cidr.evidence,
          confidence: 'High'
        });
      }
      const tcpProtocol = findAttribute(body, 'protocol', '["\']?(?:tcp|6)["\']?');
      if (ingress && cidr && tcpProtocol && portRangeIncludes(from, to, DATABASE_PORTS)) {
        const start = openIndex + 1 + cidr.offset;
        findings.push({
          ...RULES.terraformWorldOpenDatabase,
          line: content.slice(0, start).split('\n').length,
          start,
          end: start + Math.max(cidr.length, 1),
          evidence: cidr.evidence,
          confidence: 'High'
        });
      }
    } else if (resourceType === 'aws_vpc_security_group_ingress_rule') {
      const cidr = findInternetCidr(body);
      const protocol = findAttribute(body, 'ip_protocol', '["\']?-1["\']?');
      const tcpProtocol = findAttribute(body, 'ip_protocol', '["\']?(?:tcp|6)["\']?');
      const from = findAttribute(body, 'from_port', '\\d+');
      const to = findAttribute(body, 'to_port', '\\d+');
      if (cidr && protocol) {
        const start = openIndex + 1 + cidr.offset;
        findings.push({
          ...RULES.terraformWorldOpenAllPorts,
          line: content.slice(0, start).split('\n').length,
          start,
          end: start + Math.max(cidr.length, 1),
          evidence: cidr.evidence,
          confidence: 'High'
        });
      }
      if (cidr && tcpProtocol && portRangeIncludes(from, to, DATABASE_PORTS)) {
        const start = openIndex + 1 + cidr.offset;
        findings.push({
          ...RULES.terraformWorldOpenDatabase,
          line: content.slice(0, start).split('\n').length,
          start,
          end: start + Math.max(cidr.length, 1),
          evidence: cidr.evidence,
          confidence: 'High'
        });
      }
    } else if (resourceType === 'aws_security_group') {
      const { lines: bodyLines, offsets: bodyOffsets } = splitLinesWithOffsets(body);
      for (let bodyLineIndex = 0; bodyLineIndex < bodyLines.length; bodyLineIndex += 1) {
        const cleanBodyLine = stripHclComment(bodyLines[bodyLineIndex]);
        const ingressDeclaration = /^\s*ingress\s*\{/.exec(cleanBodyLine);
        if (!ingressDeclaration) continue;
        const ingressOpen = bodyOffsets[bodyLineIndex] + cleanBodyLine.indexOf('{');
        const ingressClose = matchingBrace(body, ingressOpen);
        if (ingressClose < 0) {
          incompleteReason = 'malformed_terraform_block';
          break;
        }
        const ingressBody = body.slice(ingressOpen + 1, ingressClose);
        const cidr = findInternetCidr(ingressBody);
        const protocol = findAttribute(ingressBody, 'protocol', '["\']?-1["\']?');
        const tcpProtocol = findAttribute(ingressBody, 'protocol', '["\']?(?:tcp|6)["\']?');
        const from = findAttribute(ingressBody, 'from_port', '\\d+');
        const to = findAttribute(ingressBody, 'to_port', '\\d+');
        if (cidr && protocol) {
          const start = openIndex + 1 + ingressOpen + 1 + cidr.offset;
          findings.push({
            ...RULES.terraformWorldOpenAllPorts,
            line: content.slice(0, start).split('\n').length,
            start,
            end: start + Math.max(cidr.length, 1),
            evidence: cidr.evidence,
            confidence: 'High'
          });
        } else if (cidr && from && to &&
            [22, 3389].some((port) => Number(from.evidence.split('=').at(-1)) <= port &&
              Number(to.evidence.split('=').at(-1)) >= port)) {
          const start = openIndex + 1 + ingressOpen + 1 + cidr.offset;
          findings.push({
            ...RULES.terraformWorldOpenAdmin,
            line: content.slice(0, start).split('\n').length,
            start,
            end: start + Math.max(cidr.length, 1),
            evidence: cidr.evidence,
            confidence: 'High'
          });
        }
        if (cidr && tcpProtocol && portRangeIncludes(from, to, DATABASE_PORTS)) {
          const start = openIndex + 1 + ingressOpen + 1 + cidr.offset;
          findings.push({
            ...RULES.terraformWorldOpenDatabase,
            line: content.slice(0, start).split('\n').length,
            start,
            end: start + Math.max(cidr.length, 1),
            evidence: cidr.evidence,
            confidence: 'High'
          });
        }
      }
    } else if (resourceType === 'aws_db_instance') {
      add('storage_encrypted', 'false', 'terraformUnencryptedDatabase');
      add('publicly_accessible', 'true', 'terraformPublicDatabase');
    } else if (resourceType === 'aws_ebs_volume') {
      add('encrypted', 'false', 'terraformUnencryptedEbsVolume');
    } else if (resourceType === 'azurerm_storage_container') {
      add(
        'container_access_type',
        '["\']?(?:blob|container)["\']?',
        'terraformPublicBlobContainer',
        'Medium'
      );
    } else if (resourceType === 'azurerm_network_security_rule') {
      const direction = findAttribute(body, 'direction', '["\']?Inbound["\']?');
      const access = findAttribute(body, 'access', '["\']?Allow["\']?');
      const source = findAzurePublicSource(body);
      if (direction && access && source) {
        const start = openIndex + 1 + source.offset;
        findings.push({
          ...RULES.terraformAzureWorldOpenIngress,
          line: content.slice(0, start).split('\n').length,
          start,
          end: start + Math.max(source.length, 1),
          evidence: source.evidence,
          confidence: 'High'
        });
      }
    }
    index = content.slice(0, closeIndex).split('\n').length - 1;
  }
  return { findings, incompleteReason };
};

export function analyzeInfrastructureFile(filePath, content) {
  if (typeof filePath !== 'string' || typeof content !== 'string') {
    throw new TypeError('An infrastructure file path and text content are required');
  }
  const basename = path.basename(filePath);
  const lowerBasename = basename.toLowerCase();
  const supportedFile = DOCKERFILE_PATTERN.test(basename) ||
    COMPOSE_FILE_PATTERN.test(basename) ||
    /\.tf(?:\.json)?$/i.test(lowerBasename) ||
    (/\.ya?ml$/i.test(lowerBasename) &&
      (KUBERNETES_WORKLOAD_PATTERN.test(content) ||
        KUBERNETES_RBAC_PATTERN.test(content) ||
        KUBERNETES_SERVICE_PATTERN.test(content)));
  if (supportedFile && Buffer.byteLength(content, 'utf8') > MAX_INFRASTRUCTURE_FILE_BYTES) {
    return {
      recognized: true,
      partialReason: 'infrastructure_file_size_limit_exceeded',
      findings: []
    };
  }
  if (COMPOSE_FILE_PATTERN.test(basename)) {
    return {
      recognized: true,
      partialReason: 'selected_infrastructure_rules_only',
      findings: collectYamlFindings(basename, content, 'compose')
    };
  }
  if (DOCKERFILE_PATTERN.test(basename)) {
    return {
      recognized: true,
      partialReason: 'selected_infrastructure_rules_only',
      findings: collectDockerfileFindings(content)
    };
  }
  if (TERRAFORM_JSON_PATTERN.test(lowerBasename)) {
    const result = analyzeTerraformJson(content);
    return {
      recognized: true,
      partialReason: result.incompleteReason || 'selected_infrastructure_rules_only',
      findings: result.findings
    };
  }
  if (/\.tf$/i.test(lowerBasename)) {
    const result = analyzeTerraform(content);
    return {
      recognized: true,
      partialReason: result.incompleteReason || 'selected_infrastructure_rules_only',
      findings: result.findings
    };
  }
  if (/\.ya?ml$/i.test(lowerBasename) &&
      (KUBERNETES_WORKLOAD_PATTERN.test(content) ||
        KUBERNETES_RBAC_PATTERN.test(content) ||
        KUBERNETES_SERVICE_PATTERN.test(content))) {
    return {
      recognized: true,
      partialReason: 'selected_infrastructure_rules_only',
      findings: collectYamlFindings(basename, content, 'kubernetes')
    };
  }
  return { recognized: false, partialReason: null, findings: [] };
}
