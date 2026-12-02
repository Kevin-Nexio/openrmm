-- On some networks a Mac's hostname is a name the network gives it (reported:
-- imac.localdomain on a UniFi network) rather than the name set on the Mac.
-- The agent now reports both: reported_hostname is the hostname the OS reports and
-- computer_name the Computer Name set on a Mac. hostname stays the name the
-- console shows, chosen from them by the devices.macos_name setting.
ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS reported_hostname TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS computer_name TEXT NOT NULL DEFAULT '';

-- Until each agent reconnects, the hostname it last reported is the one shown.
UPDATE agents SET reported_hostname = hostname WHERE reported_hostname = '';
