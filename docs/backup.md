# Backups and recovery

Every instance holds the whole store, so losing one volume of a cluster of three loses nothing: start the
instance with an empty volume and it copies the data from the others. A backup is for the rest: a single node
that loses its volume, a cluster that loses two, or a change that should not have been made.

**Keep a copy of `IDENTITY_MASTER_KEY` somewhere other than the backups.** It seals the signing keys in the
store and encrypts the copies in the bucket. Without it a backup cannot be used.

## Taking backups

It happens on its own. Every night at 02:30 UTC each instance writes a consistent copy of the store to
`state_machine/backups` in its data directory, named `backup_node_<node>_<time>.sqlite`, and keeps it for 7 days.

With a bucket set, the instance that leads also sends an encrypted copy there under the same name. Any service that
speaks the S3 protocol works. The bucket is checked by the first backup and not at the start, so look for
`Push backup to S3 has been finished` in the logs after you set it up. An error there names the reason.

| Variable                        | Default      | What it is                                                            |
| ------------------------------- | ------------ | --------------------------------------------------------------------- |
| `IDENTITY_BACKUP_SCHEDULE`      | `30 2 * * *` | When, as the five fields of cron. Write week days by name, as in `Sun` |
| `IDENTITY_BACKUP_RETENTION`     | `604800`     | How many seconds a backup is kept, on the instances and in the bucket |
| `IDENTITY_BACKUP_S3_ENDPOINT`   | none         | The address of the service, such as `https://s3.eu-west-1.amazonaws.com` |
| `IDENTITY_BACKUP_S3_BUCKET`     | none         | The name of the bucket                                                |
| `IDENTITY_BACKUP_S3_REGION`     | `us-east-1`  | The region of the bucket                                              |
| `IDENTITY_BACKUP_S3_ACCESS_KEY` | none         | The public half of a key that can read, write, list and delete there  |
| `IDENTITY_BACKUP_S3_SECRET_KEY` | none         | The secret half of that key                                           |
| `IDENTITY_RESTORE`              | none         | The backup to start from: `file:<path>` or `s3:<object>`              |

A file on an instance is not encrypted as a whole. The signing keys inside it are sealed and passwords are hashed, but
names and email addresses can be read.

## Restoring every instance from a backup

Use this when every volume is lost, or to go back to an earlier state. What changed after the backup is gone.

1. Stop every instance. None may keep running, or the old and the new data meet.
2. Set `IDENTITY_RESTORE` on **every** instance, to the same value. With `file:`, only node 1 reads the file, so it only
   has to be there. The master key must be the one the backup was taken under. If it was changed since,
   set that one as `IDENTITY_OTHER_MASTER_KEY`, and finish the change again.
3. Start all of them together. Node 1 checks the backup and applies it. The others drop what they have and copy it from
   node 1.
4. Once `/readyz` answers 200 everywhere, remove `IDENTITY_RESTORE`. A plain restart ignores it, because an instance
   remembers what it restored. An instance that later gets an empty volume would not remember.

On Kubernetes, use a bucket: the image has no shell, so `kubectl cp` cannot put a file into a pod.

```sh
kubectl scale statefulset/identity --replicas=0
kubectl wait --for=delete pod --selector app=identity --timeout=60s
kubectl set env statefulset/identity IDENTITY_RESTORE=s3:backup_node_1_1767225600.sqlite
kubectl scale statefulset/identity --replicas=3
kubectl rollout status statefulset/identity

# Once every pod is ready:
kubectl set env statefulset/identity IDENTITY_RESTORE-
```

## Recovering from the last instance

When two of three volumes are lost, the last instance has all the data but no majority, so it accepts no writes and is
never ready. Its data is newer than any backup. Turn it into one:

1. Stop every instance, and copy the data directory of the survivor to a safe place.
2. Start the survivor alone, whichever node it was: remove `IDENTITY_NODES` and `IDENTITY_NODE_ID`, and set
   `HQL_DANGER_RAFT_STATE_RESET=true` and `IDENTITY_BACKUP_SCHEDULE="* * * * *"`. It waits ten seconds, forgets its peers
   and starts as a single node. Keep traffic away from it: what is written from here on may be lost.
3. Within a minute there is a new file in `state_machine/backups`. Copy it out, or read its name from the bucket.
4. Stop the survivor and put its settings back. **Never start it with the reset set again**, least of all with others
   running.
5. Restore every instance from that file, as above.

## Changing the master key

Do it when somebody who should not have the key may have seen it, or as often as your rules ask. Nobody is signed out
and nothing stops.

`IDENTITY_MASTER_KEY` seals and opens. `IDENTITY_OTHER_MASTER_KEY` only opens. While both are set, the instance that
leads seals everything in the store again with the first one, at every interval of the cleanup.

Restart the instances one at a time in each step, and wait for `/readyz` before the next one:

1. Only for a cluster: set the new key as `IDENTITY_OTHER_MASTER_KEY` on every instance, so that all of them can open what
   the first ones seal with it. A single instance starts at step 2.
2. Swap the two: the new key is `IDENTITY_MASTER_KEY`, and the old one is `IDENTITY_OTHER_MASTER_KEY`.
3. After the last restart, wait until the log of the instance that leads says `no value needs the other master key`. The
   metric `identity_values_under_other_key` is then 0. With the default interval it takes ten minutes at most. The
   audit log has `secrets_resealed` for each time that something was sealed again.
4. Remove `IDENTITY_OTHER_MASTER_KEY`.

On a single instance, with the settings in `identity.env`:

```sh
old=$(sed -n 's/^IDENTITY_MASTER_KEY=//p' identity.env)
new=$(openssl rand -hex 32)

sed -i "s/^IDENTITY_MASTER_KEY=.*/IDENTITY_MASTER_KEY=$new/" identity.env
echo "IDENTITY_OTHER_MASTER_KEY=$old" >> identity.env
```

Then start the instance again with those settings.

**Keep the old key as long as you keep a backup from before the change**, which is 7 days by default. A backup needs the
key of its time: to restore one, set the old key as `IDENTITY_OTHER_MASTER_KEY`, and go on from step 3. A copy in a bucket
that was made before the bucket names had the key in them, by version 0.1, is restored with its own key as
`IDENTITY_MASTER_KEY`, and the key is changed afterwards.

## What is tested

`crates/identity/tests/suite/backup.rs` runs both recoveries on a real cluster of three at every change. After each it checks that
the user, the client and the signing keys are the same, that a token from before still verifies, that its refresh token
works, and that the user can sign in. A third test restores a node from the encrypted copy in a bucket.
