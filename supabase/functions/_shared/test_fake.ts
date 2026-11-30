// PulseFit — in-memory fake Supabase client for Deno tests (NO live DB).
//
// Supports only the PostgREST query shapes the Edge Function code under
// test actually uses: select/eq/or/gte/gt/lte/lt/order/limit/maybeSingle/
// single/insert/update/delete/rpc. Filters compare with strict equality
// (ISO date strings compare lexicographically, as in Postgres). Anything
// outside that surface throws "unsupported" so a test fails loudly
// instead of silently passing.
//
// Usage:
//   const db = new FakeClient({ members: [row], login_attempts: [] });
//   const service = db as unknown as SupabaseClient;
//   db.table("members") // read the rows back to assert on them
//   db.calls // [{ table, op }] — e.g. to prove no members lookup happened

// deno-lint-ignore-file no-explicit-any

export type Row = Record<string, any>;

type FilterOp = "eq" | "gte" | "gt" | "lte" | "lt" | "in" | "not-in";
interface Filter {
  col: string;
  op: FilterOp;
  value: any;
}

function matches(row: Row, filters: Filter[], orFilters: Filter[] = []): boolean {
  const andOk = filters.every((f) => {
    const v = row[f.col];
    switch (f.op) {
      case "eq":
        return v === f.value;
      case "gte":
        return v >= f.value;
      case "gt":
        return v > f.value;
      case "lte":
        return v <= f.value;
      case "lt":
        return v < f.value;
      case "in":
        return Array.isArray(f.value) && f.value.includes(v);
      case "not-in":
        return Array.isArray(f.value) && !f.value.includes(v);
    }
  });
  // PostgREST .or("a.eq.1,b.eq.2") is an OR group ANDed with the rest.
  return andOk && (orFilters.length === 0 || orFilters.some((f) => row[f.col] === f.value));
}

export class FakeBuilder {
  private op: "select" | "insert" | "update" | "delete" | "upsert" | null = null;
  private filters: Filter[] = [];
  private orFilters: Filter[] = [];
  private orderCol: string | null = null;
  private orderAsc = true;
  private limitN: number | null = null;
  private insertRows: Row[] = [];
  private updatePatch: Row = {};
  private upsertRow: Row = {};
  private upsertConflictCols: string[] = [];
  private countExact = false;

  constructor(
    private readonly client: FakeClient,
    private readonly table: string,
  ) {}

  select(_cols?: string, opts?: { count?: string; head?: boolean }): this {
    if (this.op === null) this.op = "select";
    if (opts?.count === "exact") this.countExact = true;
    return this;
  }

  eq(col: string, value: any): this {
    this.filters.push({ col, op: "eq", value });
    return this;
  }

  /**
   * PostgREST .or() — only the `col.eq.value,...` form is supported
   * (the shape createMemberWithMembership's duplicate check uses).
   * The group is ORed internally and ANDed with the other filters.
   */
  or(expr: string): this {
    for (const part of String(expr).split(",")) {
      const m = part.match(/^([^.]+)\.eq\.(.+)$/);
      if (m) this.orFilters.push({ col: m[1], op: "eq", value: m[2] });
    }
    return this;
  }

  gte(col: string, value: any): this {
    this.filters.push({ col, op: "gte", value });
    return this;
  }

  gt(col: string, value: any): this {
    this.filters.push({ col, op: "gt", value });
    return this;
  }

  lte(col: string, value: any): this {
    this.filters.push({ col, op: "lte", value });
    return this;
  }

  lt(col: string, value: any): this {
    this.filters.push({ col, op: "lt", value });
    return this;
  }

  in(col: string, values: any[]): this {
    this.filters.push({ col, op: "in", value: values });
    return this;
  }

  /**
   * PostgREST .not(col, op, value) — only the `not(col, "in",
   * "(a,b)")` form is supported (the shape executeNightlyJob /
   * syncExpiredMemberStatuses use to exclude ids).
   */
  not(col: string, op: string, value: any): this {
    if (op === "in") {
      const ids = String(value).replace(/^\(|\)$/g, "").split(",").map((s) => s.trim()).filter(Boolean);
      this.filters.push({ col, op: "not-in", value: ids });
      return this;
    }
    throw new Error(`unsupported .not() op: ${op}`);
  }

  /**
   * PostgREST .upsert(row, { onConflict }) — insert the row, or update
   * the existing row whose onConflict columns all match (used by
   * createMemberAuthUser's profiles upsert and the nightly
   * platform_analytics snapshot).
   */
  upsert(row: Row, opts?: { onConflict?: string }): this {
    this.op = "upsert";
    this.upsertRow = row;
    this.upsertConflictCols = opts?.onConflict
      ? opts.onConflict.split(",").map((c) => c.trim()).filter(Boolean)
      : [];
    return this;
  }

  order(col: string, opts?: { ascending?: boolean }): this {
    this.orderCol = col;
    this.orderAsc = opts?.ascending !== false;
    return this;
  }

  limit(n: number): this {
    this.limitN = n;
    return this;
  }

  insert(rows: Row | Row[]): this {
    this.op = "insert";
    this.insertRows = Array.isArray(rows) ? rows : [rows];
    return this;
  }

  update(patch: Row, opts?: { count?: string }): this {
    this.op = "update";
    this.updatePatch = patch;
    if (opts?.count === "exact") this.countExact = true;
    return this;
  }

  delete(opts?: { count?: string }): this {
    this.op = "delete";
    if (opts?.count === "exact") this.countExact = true;
    return this;
  }

  async maybeSingle(): Promise<{ data: any; error: any }> {
    const res: any = await this.execute();
    if (res.error) return { data: null, error: res.error };
    const rows = res.data as Row[];
    return { data: rows.length > 0 ? rows[0] : null, error: null };
  }

  async single(): Promise<{ data: any; error: any }> {
    const res: any = await this.execute();
    if (res.error) return { data: null, error: res.error };
    const rows = res.data as Row[];
    if (rows.length === 0) {
      return { data: null, error: { message: "No rows returned.", code: "PGRST116" } };
    }
    return { data: rows[0], error: null };
  }

  then(
    onfulfilled?: ((v: any) => any) | null,
    onrejected?: ((e: any) => any) | null,
  ): Promise<any> {
    return Promise.resolve(this.execute()).then(onfulfilled, onrejected);
  }

  private execute(): { data: any; error: any; count?: number | null } {
    const store = this.client.store[this.table] ?? (this.client.store[this.table] = []);
    this.client.calls.push({ table: this.table, op: this.op ?? "select" });
    if (this.op === "select" || this.op === null) {
      let rows = store.filter((r) => matches(r, this.filters, this.orFilters));
      if (this.orderCol) {
        const col = this.orderCol;
        const asc = this.orderAsc;
        rows = [...rows].sort((a, b) => {
          if (a[col] < b[col]) return asc ? -1 : 1;
          if (a[col] > b[col]) return asc ? 1 : -1;
          return 0;
        });
      }
      const count = rows.length;
      if (this.limitN !== null) rows = rows.slice(0, this.limitN);
      return { data: rows, error: null, count: this.countExact ? count : null };
    }
    if (this.op === "insert") {
      const inserted = this.insertRows.map((r) => {
        const row: Row = { ...r };
        if (row._id === undefined) row._id = crypto.randomUUID();
        store.push(row);
        return row;
      });
      return { data: inserted, error: null, count: inserted.length };
    }
    if (this.op === "upsert") {
      const row: Row = { ...this.upsertRow };
      const existing = this.upsertConflictCols.length > 0
        ? store.find((r) => this.upsertConflictCols.every((c) => r[c] === row[c]))
        : undefined;
      if (existing) {
        Object.assign(existing, row);
        return { data: [existing], error: null, count: 1 };
      }
      if (row._id === undefined && row.id === undefined) row._id = crypto.randomUUID();
      store.push(row);
      return { data: [row], error: null, count: 1 };
    }
    if (this.op === "update") {
      const targets = store.filter((r) => matches(r, this.filters, this.orFilters));
      for (const row of targets) Object.assign(row, this.updatePatch);
      return { data: targets, error: null, count: targets.length };
    }
    // delete
    const before = store.length;
    this.client.store[this.table] = store.filter((r) => !matches(r, this.filters, this.orFilters));
    return { data: [], error: null, count: before - this.client.store[this.table].length };
  }
}

export class FakeClient {
  store: Record<string, Row[]> = {};
  calls: Array<{ table: string; op: string }> = [];
  /** Recorded admin.updateUserById calls (change-password flow). */
  adminCalls: Array<{ id: string; attrs: Record<string, unknown> }> = [];
  /** Override to make the next admin call fail. */
  adminError: { message: string } | null = null;
  /** Auth users created through admin.createUser (registration flow). */
  adminUsers: Array<{ id: string; email?: string }> = [];
  /** Recorded admin.createUser calls (registration flow). */
  adminCreateUserCalls: Array<{ id: string; attrs: Record<string, unknown> }> = [];

  constructor(initial: Record<string, Row[]> = {}) {
    for (const [table, rows] of Object.entries(initial)) {
      this.store[table] = rows.map((r) => ({ ...r }));
    }
  }

  auth = {
    admin: {
      createUser: (attrs: Record<string, unknown>) => {
        const id = crypto.randomUUID();
        this.adminUsers.push({ id, email: attrs.email as string | undefined });
        this.adminCreateUserCalls.push({ id, attrs });
        if (this.adminError) return { data: { user: null }, error: this.adminError };
        return { data: { user: { id } }, error: null };
      },
      listUsers: (_opts?: Record<string, unknown>) => {
        return { data: { users: [...this.adminUsers] }, error: null };
      },
      updateUserById: (id: string, attrs: Record<string, unknown>) => {
        this.adminCalls.push({ id, attrs });
        if (this.adminError) return { data: { user: null }, error: this.adminError };
        return { data: { user: { id } }, error: null };
      },
    },
  };

  from(table: string): FakeBuilder {
    return new FakeBuilder(this, table);
  }

  rpc(_name: string, _params?: Record<string, unknown>): Promise<{ data: any; error: any }> {
    this.calls.push({ table: "rpc", op: _name });
    return Promise.resolve({ data: null, error: null });
  }

  table(name: string): Row[] {
    return this.store[name] ?? [];
  }

  tablesTouched(name: string): number {
    return this.calls.filter((c) => c.table === name).length;
  }
}
