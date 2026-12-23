// CapiFence example policy pol_capifence_lab 2027-01-05.1, permit and forbid rules only.
// Same rules as policy_pol_capifence_lab.json. Sensitive resources, floor checks and limits
// stay in the JSON file. Default deny; a forbid rule always wins over a permit rule.

// ---- Ceiling of role_backend_dev ----
@id("permit.notion.read.ws_lab01")
permit (
  principal in Role::"role_backend_dev",
  action == Action::"notion.page.read",
  resource in Notion::Workspace::"ws_lab01"
);

@id("permit.github.publish.inst_7781234")
permit (
  principal in Role::"role_backend_dev",
  action in [Action::"github.branch.create", Action::"github.commit.create", Action::"github.pull_request.create"],
  resource in GitHub::Installation::"inst_7781234"
);

@id("permit.github.publish.inst_7781299")
permit (
  principal in Role::"role_backend_dev",
  action in [Action::"github.branch.create", Action::"github.commit.create", Action::"github.pull_request.create"],
  resource in GitHub::Installation::"inst_7781299"
);

@id("permit.postgresql.select.pg_lab")
permit (
  principal in Role::"role_backend_dev",
  action == Action::"postgresql.table.select",
  resource in Postgres::Database::"pg_lab"
);

// ---- Forbid rules (set by the security admin) ----
@id("forbid.payroll")
forbid (
  principal,
  action,
  resource in Notion::Page::"9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b"
);

@id("forbid.merge_by_agent")
forbid (
  principal,
  action == Action::"github.pull_request.merge",
  resource
);

@id("forbid.protected_branch_write")
forbid (
  principal,
  action in [Action::"github.commit.create", Action::"github.branch.update"],
  resource
)
when { context has branch_name && context.branch_name == "main" };

@id("forbid.public_gist")
forbid (
  principal,
  action == Action::"github.gist.create",
  resource
)
when { context has visibility && context.visibility == "public" };

@id("forbid.prod_db_destructive")
forbid (
  principal,
  action in [Action::"DESTRUCTIVE", Action::"ADMIN"],
  resource in Postgres::Database::"pg_prod"
);

@id("forbid.admin_actions")
forbid (
  principal,
  action in Action::"ADMIN",
  resource
);
