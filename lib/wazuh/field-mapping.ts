export type ProductFieldMapping = {
  label: string;
  values: string[];
  fields: string[];
};

// Update these mappings when the environment stores product/vendor values in different index fields.
export const PRODUCT_FIELD_MAPPINGS: ProductFieldMapping[] = [
  {
    label: 'Palo Alto',
    values: ['paloalto', 'palo alto', 'panw', 'pan-os', 'panos'],
    fields: ['decoder.name', 'data.product.name.keyword', 'data.product.name', 'data.vendor.keyword', 'data.vendor', 'rule.groups']
  },
  {
    label: 'Cisco FTD',
    values: ['cisco-ftd', 'cisco ftd', 'ftd', 'firepower', 'cisco firepower'],
    fields: ['decoder.name', 'data.product.name.keyword', 'data.product.name', 'data.vendor.keyword', 'data.vendor', 'rule.groups']
  },
  {
    label: 'FTD',
    values: ['ftd', 'firepower', 'cisco ftd', 'cisco firepower'],
    fields: ['decoder.name', 'data.product.name.keyword', 'data.product.name', 'data.vendor.keyword', 'data.vendor', 'rule.groups']
  },
  {
    label: 'Linux',
    values: ['linux'],
    fields: ['data.os.name.keyword', 'data.os.name', 'agent.os.name.keyword', 'agent.os.name', 'rule.groups']
  },
  {
    label: 'Windows',
    values: ['windows'],
    fields: ['data.os.name.keyword', 'data.os.name', 'agent.os.name.keyword', 'agent.os.name', 'rule.groups']
  },
  {
    label: 'Other',
    values: ['other'],
    fields: ['data.product.name.keyword', 'data.product.name', 'data.vendor.keyword', 'data.vendor', 'rule.groups']
  }
];

export function productLabels(): string[] {
  return PRODUCT_FIELD_MAPPINGS.map((entry) => entry.label);
}
