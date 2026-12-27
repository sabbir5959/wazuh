import type { AlertFilters, SeverityFilter } from './types';
import { PRODUCT_FIELD_MAPPINGS } from './field-mapping';
import { severityLevelsForFilter } from './severity';
import { histogramFor, rangeClause, windowOrDefault } from './time-window';

export const DEFAULT_ALERT_FIELDS = [
  // The raw line the agent shipped. Without it an alert from a product whose decoder extracted
  // nothing — and that is most appliance logs — arrives with a rule name and no evidence: the
  // detail panel can only say what the rule is called, never what actually happened.
  'full_log',
  'data.full_log',
  'message',
  'data.message',
  // Every decoded field, whatever the decoder chose to call it. The named entries below stay
  // because the table reads specific ones by name, but this is what makes the detail complete
  // for a product nobody wrote a mapping for.
  'data.*',
  'location',
  'predecoder.hostname',
  'predecoder.program_name',
  'manager.name',
  'id',
  'timestamp',
  '@timestamp',
  'decoder.name',
  'rule.id',
  'rule.id.keyword',
  'rule.description',
  'rule.groups',
  'rule.level',
  'rule.mitre.id',
  'rule.mitre.tactic',
  'data.rule.id',
  'data.rule.id.keyword',
  'data.rule.description',
  'data.srcip',
  'data.src_ip',
  'data.srcaddr',
  'data.src_addr',
  'data.source_address',
  'source_address',
  'data.dstip',
  'data.dst_ip',
  'data.dstaddr',
  'data.dst_addr',
  'data.destination_address',
  'destination_address',
  'data.src_port',
  'src_port',
  'data.source_port',
  'source_port',
  'data.dst_port',
  'dst_port',
  'data.destination_port',
  'destination_port',
  'data.protocol',
  'protocol',
  'data.proto',
  'data.ip_proto',
  'data.src_host',
  'data.src_hostname',
  'data.source.hostname',
  'data.dst_host',
  'data.dst_hostname',
  'data.destination.hostname',
  'data.source.name',
  'data.destination.name',
  'source.name',
  'destination.name',
  'data.product.name',
  'data.product',
  'data.product.vendor',
  'data.vendor',
  'agent.name',
  'agent.id',
  'agent.hostname',
  'host.name',
  'hostname',
  'user.name',
  'username',
  'data.user.name',
  'event.action',
  'event.category',
  'event.type',
  'process.command_line',
  'process.command',
  'process.name',
  'file.path',
  'file.hash.sha256',
  'file.hash.md5',
  'file.hash.sha1',
  'url.full',
  'url.original',
  'destination.domain',
  'source.domain',
  'domain',
  'data.hash',
  'data.mitre.technique',
  'data.mitre.id',
  'mitre.technique',
  'mitre.id'
];

export function normalizeSeverity(value: string | null | undefined): SeverityFilter {
  if (value === 'critical' || value === 'high' || value === 'medium' || value === 'low' || value === 'all') {
    return value;
  }

  return 'all';
}

export function normalizeText(value: string | null | undefined): string {
  return value?.trim() ?? '';
}

export function normalizeFilters(input: Partial<AlertFilters> & Record<string, string | undefined>): AlertFilters {
  return {
    ...windowOrDefault({ start: input.start, end: input.end }),
    severity: normalizeSeverity(input.severity),
    product: normalizeText(input.product),
    sourceIp: normalizeText(input.sourceIp),
    destinationIp: normalizeText(input.destinationIp),
    ruleId: normalizeText(input.ruleId),
    agent: normalizeText(input.agent),
    hostname: normalizeText(input.hostname),
    username: normalizeText(input.username),
    protocol: normalizeText(input.protocol),
    eventCategory: normalizeText(input.eventCategory),
    hash: normalizeText(input.hash),
    domain: normalizeText(input.domain),
    process: normalizeText(input.process),
    eventType: normalizeText(input.eventType)
  };
}

function severityRangeClause(severity: SeverityFilter) {
  if (severity === 'all') {
    return undefined;
  }

  const levels = severityLevelsForFilter(severity);
  return {
    bool: {
      should: levels.map((level) => ({ term: { 'rule.level': level } })),
      minimum_should_match: 1
    }
  };
}

function productClause(product: string | undefined) {
  if (!product) {
    return undefined;
  }

  const normalizedProduct = product.trim().toLowerCase();
  const mapping = PRODUCT_FIELD_MAPPINGS.find((entry) => {
    const labelMatch = entry.label.toLowerCase() === normalizedProduct;
    const valueMatch = entry.values.some((value) => value.toLowerCase() === normalizedProduct);
    return labelMatch || valueMatch;
  });

  const fallbackFields = ['decoder.name', 'data.product.name^2', 'data.vendor^2', 'rule.groups'];

  if (!mapping) {
    return {
      multi_match: {
        query: product,
        fields: fallbackFields
      }
    };
  }

  return {
    bool: {
      should: mapping.fields.flatMap((field) => mapping.values.map((value) => ({ match_phrase: { [field]: value } }))),
      minimum_should_match: 1
    }
  };
}

// Network fields differ per decoder: Palo Alto uses source_address, Cisco FTD src_ip, stock Wazuh srcip.
export const SOURCE_IP_FIELDS = ['data.source_address', 'data.srcip', 'data.src_ip'];
export const DESTINATION_IP_FIELDS = ['data.destination_address', 'data.dstip', 'data.dst_ip'];
export const DESTINATION_PORT_FIELDS = ['data.destination_port', 'data.dstport', 'data.dst_port'];
// Account names, likewise: *nix decoders use srcuser/dstuser, Windows events their own eventdata.
export const USER_FIELDS = ['data.srcuser', 'data.dstuser', 'data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName'];

// wazuh-alerts-* maps strings as plain keyword fields; .keyword variants only exist in custom templates.
export function anyTermClause(fields: string[], value: string) {
  return {
    bool: {
      should: fields.flatMap((field) => [{ term: { [field]: value } }, { term: { [`${field}.keyword`]: value } }]),
      minimum_should_match: 1
    }
  };
}

export function buildAlertQuery(filters: AlertFilters) {
  const normalized = normalizeFilters(filters);
  const must: unknown[] = [];
  const filter: unknown[] = [];

  filter.push(rangeClause('timestamp', normalized));

  const severityFilter = severityRangeClause(normalized.severity ?? 'all');
  if (severityFilter) {
    filter.push(severityFilter);
  }

  const productFilter = productClause(normalized.product);
  if (productFilter) {
    filter.push(productFilter);
  }

  if (normalized.sourceIp) {
    filter.push(anyTermClause(SOURCE_IP_FIELDS, normalized.sourceIp));
  }

  if (normalized.destinationIp) {
    filter.push(anyTermClause(DESTINATION_IP_FIELDS, normalized.destinationIp));
  }

  if (normalized.ruleId) {
    filter.push({ bool: { should: [{ term: { 'rule.id': normalized.ruleId } }, { term: { 'rule.id.keyword': normalized.ruleId } }], minimum_should_match: 1 } });
  }

  if (normalized.agent) {
    filter.push({ bool: { should: [{ term: { 'agent.name.keyword': normalized.agent } }, { term: { 'agent.name': normalized.agent } }, { term: { 'agent.id.keyword': normalized.agent } }, { term: { 'agent.id': normalized.agent } }, { term: { 'agent.hostname.keyword': normalized.agent } }, { term: { 'agent.hostname': normalized.agent } }], minimum_should_match: 1 } });
  }

  if (normalized.hostname) {
    filter.push({ bool: { should: [{ term: { 'host.name.keyword': normalized.hostname } }, { term: { 'host.name': normalized.hostname } }, { term: { 'hostname.keyword': normalized.hostname } }, { term: { 'hostname': normalized.hostname } }], minimum_should_match: 1 } });
  }

  if (normalized.username) {
    filter.push({ bool: { should: [{ term: { 'user.name.keyword': normalized.username } }, { term: { 'user.name': normalized.username } }, { term: { 'data.user.name.keyword': normalized.username } }, { term: { 'data.user.name': normalized.username } }, { term: { 'username.keyword': normalized.username } }, { term: { 'username': normalized.username } }], minimum_should_match: 1 } });
  }

  if (normalized.protocol) {
    filter.push({ bool: { should: [{ term: { 'data.protocol.keyword': normalized.protocol } }, { term: { 'data.protocol': normalized.protocol } }, { term: { 'protocol.keyword': normalized.protocol } }, { term: { 'protocol': normalized.protocol } }, { term: { 'data.proto.keyword': normalized.protocol } }, { term: { 'data.proto': normalized.protocol } }], minimum_should_match: 1 } });
  }

  if (normalized.eventCategory) {
    filter.push({ bool: { should: [{ term: { 'event.category.keyword': normalized.eventCategory } }, { term: { 'event.category': normalized.eventCategory } }, { term: { 'data.category.keyword': normalized.eventCategory } }, { term: { 'data.category': normalized.eventCategory } }], minimum_should_match: 1 } });
  }

  if (normalized.hash) {
    filter.push({ bool: { should: [{ term: { 'file.hash.sha256.keyword': normalized.hash } }, { term: { 'file.hash.sha256': normalized.hash } }, { term: { 'file.hash.md5.keyword': normalized.hash } }, { term: { 'file.hash.md5': normalized.hash } }, { term: { 'file.hash.sha1.keyword': normalized.hash } }, { term: { 'file.hash.sha1': normalized.hash } }, { term: { 'data.hash.keyword': normalized.hash } }, { term: { 'data.hash': normalized.hash } }], minimum_should_match: 1 } });
  }

  if (normalized.domain) {
    filter.push({ bool: { should: [{ term: { 'destination.domain.keyword': normalized.domain } }, { term: { 'destination.domain': normalized.domain } }, { term: { 'source.domain.keyword': normalized.domain } }, { term: { 'source.domain': normalized.domain } }, { term: { 'domain.keyword': normalized.domain } }, { term: { 'domain': normalized.domain } }], minimum_should_match: 1 } });
  }

  if (normalized.process) {
    filter.push({ bool: { should: [{ term: { 'process.name.keyword': normalized.process } }, { term: { 'process.name': normalized.process } }, { term: { 'data.process.name.keyword': normalized.process } }, { term: { 'data.process.name': normalized.process } }, { term: { 'process.command.keyword': normalized.process } }, { term: { 'process.command': normalized.process } }], minimum_should_match: 1 } });
  }

  if (normalized.eventType) {
    filter.push({ bool: { should: [{ term: { 'event.type.keyword': normalized.eventType } }, { term: { 'event.type': normalized.eventType } }, { term: { 'data.type.keyword': normalized.eventType } }, { term: { 'data.type': normalized.eventType } }], minimum_should_match: 1 } });
  }

  return {
    query: {
      bool: {
        must,
        filter
      }
    }
  };
}

export function buildAlertsSearchBody(filters: AlertFilters, page: number, pageSize: number) {
  const safePage = Number.isFinite(page) && page > 0 ? Math.floor(page) : 1;
  const safePageSize = Number.isFinite(pageSize) && pageSize > 0 ? Math.min(Math.floor(pageSize), 100) : 20;
  const query = buildAlertQuery(filters);

  return {
    track_total_hits: true,
    from: (safePage - 1) * safePageSize,
    size: safePageSize,
    sort: [{ timestamp: { order: 'desc', unmapped_type: 'date' } }],
    _source: DEFAULT_ALERT_FIELDS,
    ...query
  };
}

export function buildAlertAggregationQuery(filters: AlertFilters) {
  const query = buildAlertQuery(filters);

  return {
    size: 0,
    track_total_hits: true,
    query: query.query,
    aggs: {
      alert_trend: { date_histogram: histogramFor(filters).date_histogram },
      severity_distribution: {
        filters: {
          filters: {
            critical: { range: { 'rule.level': { gte: 12 } } },
            high: { range: { 'rule.level': { gte: 8, lte: 11 } } },
            medium: { range: { 'rule.level': { gte: 4, lte: 7 } } },
            low: { range: { 'rule.level': { gte: 0, lte: 3 } } }
          }
        }
      },
      product_options: {
        terms: {
          field: 'data.product.name',
          size: 10,
          missing: 'unknown'
        }
      },
      event_category_options: {
        terms: {
          field: 'event.category',
          size: 10,
          missing: 'unknown'
        }
      },
      top_destination_ips: {
        terms: {
          field: 'data.destination_address',
          size: 10,
          missing: 'N/A'
        },
        aggs: {
          first_seen: { min: { field: 'timestamp' } },
          last_seen: { max: { field: 'timestamp' } },
          source_count: { cardinality: { field: 'data.source_address' } },
          rule_count: { cardinality: { field: 'rule.id' } },
          max_level: { max: { field: 'rule.level' } }
        }
      },
      top_agents: {
        terms: {
          field: 'agent.name',
          size: 10,
          missing: 'N/A'
        },
        aggs: {
          first_seen: { min: { field: 'timestamp' } },
          last_seen: { max: { field: 'timestamp' } },
          rule_count: { cardinality: { field: 'rule.id' } },
          max_level: { max: { field: 'rule.level' } }
        }
      },
      top_users: {
        terms: {
          field: 'user.name',
          size: 10,
          missing: 'N/A'
        },
        aggs: {
          first_seen: { min: { field: 'timestamp' } },
          last_seen: { max: { field: 'timestamp' } },
          agent_count: { cardinality: { field: 'agent.name' } },
          rule_count: { cardinality: { field: 'rule.id' } },
          max_level: { max: { field: 'rule.level' } }
        }
      }
    }
  };
}

export function buildTopSourceIpQuery(filters: AlertFilters) {
  return {
    size: 0,
    track_total_hits: true,
    query: buildAlertQuery(filters).query,
    aggs: Object.fromEntries(SOURCE_IP_FIELDS.map((field, index) => [
      `top_source_ips_${index}`,
      {
        terms: { field, size: 10 },
        aggs: {
          first_seen: { min: { field: 'timestamp' } },
          last_seen: { max: { field: 'timestamp' } },
          rule_count: { cardinality: { field: 'rule.id' } },
          destination_ip_count: { cardinality: { field: DESTINATION_IP_FIELDS[index] } },
          max_level: { max: { field: 'rule.level' } }
        }
      }
    ]))
  };
}

export function buildTopRulesQuery(filters: AlertFilters) {
  return {
    size: 0,
    track_total_hits: true,
    query: buildAlertQuery(filters).query,
    aggs: {
      top_rules_rule_id: {
        terms: {
          field: 'rule.id.keyword',
          size: 10,
          missing: 'N/A'
        },
        aggs: {
          first_seen: { min: { field: 'timestamp' } },
          last_seen: { max: { field: 'timestamp' } },
          description: {
            top_hits: {
              size: 1,
              _source: { includes: ['rule.description', 'rule.groups', 'rule.level', 'event.category', 'data.product.name', 'data.vendor'] }
            }
          },
          max_level: { max: { field: 'rule.level' } }
        }
      },
      top_rules_data_rule_id: {
        terms: {
          field: 'data.rule.id.keyword',
          size: 10,
          missing: 'N/A'
        },
        aggs: {
          first_seen: { min: { field: 'timestamp' } },
          last_seen: { max: { field: 'timestamp' } },
          description: {
            top_hits: {
              size: 1,
              _source: { includes: ['data.rule.description', 'rule.groups', 'rule.level', 'event.category', 'data.product.name', 'data.vendor'] }
            }
          },
          max_level: { max: { field: 'rule.level' } }
        }
      },
      top_rules_rule_id_plain: {
        terms: {
          field: 'rule.id',
          size: 10,
          missing: 'N/A'
        },
        aggs: {
          first_seen: { min: { field: 'timestamp' } },
          last_seen: { max: { field: 'timestamp' } },
          description: {
            top_hits: {
              size: 1,
              _source: { includes: ['rule.description', 'rule.groups', 'rule.level', 'event.category', 'data.product.name', 'data.vendor'] }
            }
          },
          max_level: { max: { field: 'rule.level' } }
        }
      },
      top_rules_data_rule_id_plain: {
        terms: {
          field: 'data.rule.id',
          size: 10,
          missing: 'N/A'
        },
        aggs: {
          first_seen: { min: { field: 'timestamp' } },
          last_seen: { max: { field: 'timestamp' } },
          description: {
            top_hits: {
              size: 1,
              _source: { includes: ['data.rule.description', 'rule.groups', 'rule.level', 'event.category', 'data.product.name', 'data.vendor'] }
            }
          },
          max_level: { max: { field: 'rule.level' } }
        }
      }
    }
  };
}

export function buildSeverityQuery(filters: AlertFilters) {
  return buildAlertAggregationQuery(filters);
}
