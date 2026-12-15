// A small strict JSON-schema check for model output. Supports type, enum, properties, required,
// items, maxLength, maxItems, minimum and maximum. Unknown properties are dropped, not trusted.
export function validate(schema, value, at = 'answer') {
  const fail = message => { throw new Error(`${at}: ${message}`); };
  if (schema.enum && !schema.enum.includes(value)) fail(`must be one of ${schema.enum.join(', ')}`);
  switch (schema.type) {
    case 'string':
      if (typeof value !== 'string') fail('must be a string');
      return schema.maxLength ? value.slice(0, schema.maxLength) : value;
    case 'integer':
    case 'number':
      if (typeof value !== 'number' || !Number.isFinite(value) || (schema.type === 'integer' && !Number.isInteger(value))) fail('must be a number');
      if (schema.minimum !== undefined && value < schema.minimum) fail('is too small');
      if (schema.maximum !== undefined && value > schema.maximum) fail('is too large');
      return value;
    case 'boolean':
      if (typeof value !== 'boolean') fail('must be true or false');
      return value;
    case 'array': {
      if (!Array.isArray(value)) fail('must be a list');
      return value.slice(0, schema.maxItems ?? 100).map((item, index) => validate(schema.items, item, `${at}[${index}]`));
    }
    case 'object': {
      if (!value || typeof value !== 'object' || Array.isArray(value)) fail('must be an object');
      const out = {};
      for (const key of schema.required || []) if (!(key in value)) fail(`missing ${key}`);
      for (const [key, sub] of Object.entries(schema.properties || {})) if (key in value && value[key] !== null) out[key] = validate(sub, value[key], `${at}.${key}`);
      return out;
    }
    default: return value;
  }
}
