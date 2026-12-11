-- Follow-up to 0030 (2.0, before R1). 0030 matched each session to an
-- account by name. Before 2.0, renaming an account left its sessions under
-- the old name, so if that name was later given to a new account, 0030
-- handed the renamed account's old sessions to the new one.
--
-- Sessions have no creation time, but every session has lasted exactly seven
-- days from sign-in, so its sign-in was expires_at minus seven days. A
-- session that began before its account was created belonged to someone
-- else; it is ended here. One second of slack keeps the session that
-- first-run setup opens straight after creating the first admin.
DELETE FROM sessions
WHERE EXISTS (
    SELECT 1 FROM users
    WHERE users.id = sessions.user_id
      AND julianday(sessions.expires_at) - 7 < julianday(users.created_at) - 1.0 / 86400
);

-- Sessions 0030 could not match to any account are already refused at
-- sign-in; remove them rather than wait for them to expire.
DELETE FROM sessions WHERE user_id = 0;
