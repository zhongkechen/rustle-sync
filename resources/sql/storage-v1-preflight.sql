-- SPDX-License-Identifier: MPL-2.0
-- Resolve every required column without reading the contents of large tables.
SELECT s.name, s.value, f.id, f.config, a.folder, a.data,
       i.folder, i.path, i.entry, i.stamp, i.info,
       p.folder, p.path, p.entry, p.info, p.baseline,
       q.folder, q.path, q.signature, q.piece, q.length,
       r.folder, r.root, r.id, r.path, r.stored, r.hash, r.archived_at, r.mode, r.reason, r.stamp,
       j.id, j.data, e.id, e.time, e.kind, e.level, e.folder, e.message, e.unread,
       d.folder, d.message, d.first_seen, d.last_seen, d.acknowledged,
       o.folder, o.purpose, o.root, o.path, o.data
FROM settings s, folders f, advanced_shares a, files i, partial_files p,
     partial_stage_progress q, archives r,
     transfer_jobs j, diagnostic_events e, diagnostic_alerts d, object_refs o
LIMIT 0
