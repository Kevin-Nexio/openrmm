-- Configurable execution timeout for scheduled tasks and jobs (5s..24h,
-- default 600s / 10m matching the historical agent limit).
--
-- Tasks carry a timeout_sec that is snapshotted onto every job the task
-- creates (both scheduled runs and manual "Run now" invocations). Ad-hoc,
-- library-script, and bulk jobs can also set their own timeout_sec at creation.
-- Older agents ignore the new timeout_sec wire field and keep the 10-minute
-- fallback; updated agents enforce the per-job timeout.

ALTER TABLE tasks
    ADD COLUMN IF NOT EXISTS timeout_sec INTEGER NOT NULL DEFAULT 600;
ALTER TABLE tasks
    DROP CONSTRAINT IF EXISTS tasks_timeout_valid;
ALTER TABLE tasks
    ADD CONSTRAINT tasks_timeout_valid
    CHECK (timeout_sec BETWEEN 5 AND 86400);

ALTER TABLE jobs
    ADD COLUMN IF NOT EXISTS timeout_sec INTEGER NOT NULL DEFAULT 600;
ALTER TABLE jobs
    DROP CONSTRAINT IF EXISTS jobs_timeout_valid;
ALTER TABLE jobs
    ADD CONSTRAINT jobs_timeout_valid
    CHECK (timeout_sec BETWEEN 5 AND 86400);

-- The scheduler asks, every tick and for each task on each online device,
-- whether the task's previous run there is unfinished. Jobs are kept, so the
-- index of a task's runs on a device (045) holds every run ever made; this one
-- holds only the unfinished few.
CREATE INDEX IF NOT EXISTS idx_jobs_task_unfinished ON jobs (task_id, agent_id)
    WHERE status IN ('pending', 'sent', 'running');
