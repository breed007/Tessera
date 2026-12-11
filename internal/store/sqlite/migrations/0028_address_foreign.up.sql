-- When another device held an address (2.0 B2).
--
-- Part of the entity layer: rewritten on every rebuild from the log. Facts
-- recorded against the address in these spans belong to that other device,
-- so a host's evidence leaves them out as the reconciler does. Each span is
-- "from,to" in Unix nanoseconds (from 0 is open toward the past), spans
-- separated by ";". Empty when no other device held the address.
ALTER TABLE addresses ADD COLUMN foreign_spans TEXT NOT NULL DEFAULT '';
