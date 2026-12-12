export class JCSError extends Error {}

/** More JSON values than parseStrictLimit's cap (Go: core.ErrJSONValues). */
export class JSONValuesError extends JCSError {}
