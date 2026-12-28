-- A policy and a patch policy can leave out a client, a site or a department,
-- not only a device. An exception now names its scope the way an assignment
-- does, and covers whatever devices the scope holds when the policy is
-- resolved. Every existing exception stays: it becomes one for its device.
ALTER TABLE policy_exclusions RENAME COLUMN agent_id TO scope_id;
ALTER TABLE policy_exclusions
    ADD COLUMN scope_type TEXT NOT NULL DEFAULT 'agent',
    DROP CONSTRAINT policy_exclusions_agent_id_fkey,
    DROP CONSTRAINT policy_exclusions_pkey;
ALTER TABLE policy_exclusions
    ALTER COLUMN scope_type DROP DEFAULT,
    ADD CONSTRAINT policy_exclusions_pkey PRIMARY KEY (policy_id, scope_type, scope_id),
    ADD CONSTRAINT policy_exclusions_scope_valid CHECK (scope_type IN ('client', 'site', 'group', 'agent'));
DROP INDEX idx_policy_exclusions_agent;
CREATE INDEX idx_policy_exclusions_scope ON policy_exclusions (scope_type, scope_id);

ALTER TABLE patch_policy_exclusions RENAME COLUMN agent_id TO scope_id;
ALTER TABLE patch_policy_exclusions
    ADD COLUMN scope_type TEXT NOT NULL DEFAULT 'agent',
    DROP CONSTRAINT patch_policy_exclusions_agent_id_fkey,
    DROP CONSTRAINT patch_policy_exclusions_pkey;
ALTER TABLE patch_policy_exclusions
    ALTER COLUMN scope_type DROP DEFAULT,
    ADD CONSTRAINT patch_policy_exclusions_pkey PRIMARY KEY (policy_id, scope_type, scope_id),
    ADD CONSTRAINT patch_policy_exclusions_scope_valid CHECK (scope_type IN ('client', 'site', 'group', 'agent'));
DROP INDEX idx_patch_policy_exclusions_agent;
CREATE INDEX idx_patch_policy_exclusions_scope ON patch_policy_exclusions (scope_type, scope_id);

-- scope_id points at one of four tables, so no foreign key can cover it. A
-- device's exceptions went away with the device; these triggers keep that, and
-- do the same for the other scopes. A trigger rather than the delete handlers,
-- because deleting a client removes its sites and departments by cascade.
CREATE OR REPLACE FUNCTION prune_policy_exclusions() RETURNS TRIGGER AS $$
BEGIN
    DELETE FROM policy_exclusions WHERE scope_type = TG_ARGV[0] AND scope_id = OLD.id;
    DELETE FROM patch_policy_exclusions WHERE scope_type = TG_ARGV[0] AND scope_id = OLD.id;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prune_policy_exclusions_agent ON agents;
CREATE TRIGGER trg_prune_policy_exclusions_agent
    AFTER DELETE ON agents
    FOR EACH ROW EXECUTE FUNCTION prune_policy_exclusions('agent');

DROP TRIGGER IF EXISTS trg_prune_policy_exclusions_site ON sites;
CREATE TRIGGER trg_prune_policy_exclusions_site
    AFTER DELETE ON sites
    FOR EACH ROW EXECUTE FUNCTION prune_policy_exclusions('site');

DROP TRIGGER IF EXISTS trg_prune_policy_exclusions_group ON device_groups;
CREATE TRIGGER trg_prune_policy_exclusions_group
    AFTER DELETE ON device_groups
    FOR EACH ROW EXECUTE FUNCTION prune_policy_exclusions('group');

DROP TRIGGER IF EXISTS trg_prune_policy_exclusions_client ON clients;
CREATE TRIGGER trg_prune_policy_exclusions_client
    AFTER DELETE ON clients
    FOR EACH ROW EXECUTE FUNCTION prune_policy_exclusions('client');
