-- The scheduler asks, every tick and for each task on each connected device,
-- when the task last ran there (LastTaskRunTime: max(created_at) for one task
-- and one device), and so does each device's task list. Jobs are kept, and the
-- only index was on task_id alone, so each answer read every job the task ever
-- made, on every device. This index answers it from one entry. Jobs that are
-- not a task's run (task_id NULL) stay out of it.
CREATE INDEX IF NOT EXISTS idx_jobs_task_agent_created
    ON jobs (task_id, agent_id, created_at DESC)
    WHERE task_id IS NOT NULL;

-- Its leading column serves every lookup by task_id, so the old index only
-- added work to each job insert.
DROP INDEX IF EXISTS idx_jobs_task;
