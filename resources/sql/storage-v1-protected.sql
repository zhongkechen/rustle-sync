-- SPDX-License-Identifier: MPL-2.0
-- Execute only while creating a protected database, inside the base schema transaction.
CREATE TABLE object_refs (
    folder TEXT NOT NULL REFERENCES folders(id),
    purpose INTEGER NOT NULL CHECK (purpose BETWEEN 1 AND 4),
    root BLOB NOT NULL CHECK (
        (purpose = 2 AND length(root) > 0) OR (purpose != 2 AND length(root) = 0)
    ),
    path BLOB NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (folder, purpose, root, path)
) STRICT, WITHOUT ROWID;
INSERT INTO settings(name, value) VALUES ('required_features', '[]');
