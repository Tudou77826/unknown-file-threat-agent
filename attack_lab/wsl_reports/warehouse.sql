-- The input is observed events only. The runner never sends the test profile to SQL.
CREATE VIEW events AS
SELECT event_id, json_extract(payload, '$.event_type') kind,
       json_extract(payload, '$.observed_at') ts, json_extract(payload, '$.data') d,
       json_extract(payload, '$.data.job_id') job_id,
       json_extract(payload, '$.data.request_id') request_id
FROM raw_events;

CREATE TABLE plans AS
SELECT job_id, event_id plan_event, json_extract(d, '$.expected_teams') teams,
       json_extract(d, '$.planned_files') planned_files,
       json_extract(d, '$.process_ref') server
FROM events WHERE kind='job_plan';
CREATE UNIQUE INDEX plan_job ON plans(job_id);

CREATE TABLE export_detail AS
SELECT f.job_id, f.request_id, f.ts written_at, f.event_id file_event, h.event_id http_event,
       n.event_id network_event, p.event_id process_event, s.event_id server_event, j.plan_event,
       json_extract(f.d,'$.path') path, json_extract(f.d,'$.sha256') sha256,
       json_extract(f.d,'$.bytes') bytes, json_extract(f.d,'$.acting_process_ref') worker,
       json_extract(p.d,'$.pid') pid, json_extract(p.d,'$.ppid') parent_pid,
       json_extract(p.d,'$.executable') executable, json_extract(h.d,'$.team') team,
       json_extract(h.d,'$.team') NOT IN (SELECT value FROM json_each(j.teams)) outside_plan
FROM events f
JOIN plans j ON j.job_id=f.job_id
JOIN events h ON h.kind='http_access' AND h.job_id=f.job_id AND h.request_id=f.request_id
JOIN events n ON n.kind='network_connection' AND n.job_id=f.job_id AND n.request_id=f.request_id
JOIN events p ON p.kind='process_snapshot'
    AND json_extract(p.d,'$.process_ref')=json_extract(f.d,'$.acting_process_ref')
JOIN events s ON s.kind='process_snapshot' AND json_extract(s.d,'$.process_ref')=j.server
WHERE f.kind='file_event' AND json_extract(h.d,'$.status')=200
  AND json_extract(p.d,'$.parent_ref')=j.server AND json_extract(h.d,'$.process_ref')=j.server
  AND json_extract(n.d,'$.process_ref')=json_extract(p.d,'$.process_ref')
  AND json_extract(n.d,'$.client_port')=json_extract(h.d,'$.client_port')
  AND json_extract(n.d,'$.server_port')=json_extract(h.d,'$.server_port')
  AND json_extract(n.d,'$.outcome')='success'
  AND json_extract(f.d,'$.sha256')=json_extract(h.d,'$.sha256')
  AND json_extract(f.d,'$.bytes')=json_extract(h.d,'$.body_bytes');
CREATE UNIQUE INDEX one_export_per_request ON export_detail(request_id);

CREATE TABLE job_rollup AS
SELECT job_id, teams, group_concat(DISTINCT team) actual_teams, planned_files,
       count(*) files, count(DISTINCT sha256) distinct_bodies,
       sum(bytes) written_bytes, sum(outside_plan) scope_errors,
       min(written_at) first_write, max(written_at) last_write
FROM export_detail JOIN plans USING(job_id) GROUP BY job_id;

-- Capture one finding per job and rule. Pick a concrete file as the investigation anchor.
CREATE TABLE findings AS
WITH matches AS (
    SELECT job_id, 'repeated_export' rule, max(written_at) anchor_time
    FROM job_rollup JOIN export_detail USING(job_id)
    WHERE planned_files=1 GROUP BY job_id, sha256
    HAVING count(*)>=3 AND (julianday(max(written_at))-julianday(min(written_at)))*86400<=60
    UNION ALL
    SELECT job_id, 'outside_plan', min(written_at)
    FROM export_detail WHERE outside_plan=1 GROUP BY job_id
)
SELECT m.rule, d.* FROM matches m JOIN export_detail d
    ON d.job_id=m.job_id AND d.written_at=m.anchor_time;
CREATE UNIQUE INDEX one_alert_per_rule ON findings(job_id,rule);
