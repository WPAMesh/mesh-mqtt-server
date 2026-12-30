DROP TABLE registry.bridge_members;
DROP TABLE registry.bridges;
ALTER TABLE registry.links DROP COLUMN since, DROP COLUMN until;
