# Contracts

Every message that crosses from one pair's code to another's has a JSON Schema
here, written before either side builds it. When the main documentation and a
contract disagree, the contract is the reference.

## File layout (checked by CI)

```
contracts/
├── <message_name>.schema.json      one schema per message
└── samples/
    └── <message_name>/             same name as the schema
        ├── example_1.json
        └── ...
```

- The schema file name, without `.schema.json`, must match the samples folder name.
- CI validates every sample against its schema, and fails if a samples folder has no schema.
- Set `"$schema"` in each schema to the draft you use (Draft 2020-12 is assumed if missing).
- Samples produced by the Agent's local-copy setting go here, after removing anything private.

The message names, and whether schema version 3 is one schema or one schema per
message type, are Pair 1's decision with the receiving pairs. This README only
fixes how files are laid out so CI can check them.

## Changing a contract

1. Open a PR that changes the schema and its samples together.
2. Tick every pair that sends or receives the message in the PR template.
3. Merge only after each of those pairs has approved.

## Contracts expected in term 1

| Message | Sender | Receivers | Status |
|---|---|---|---|
| Data delivery, schema v3 (`process_batch`, `canary_alert`, `process_end`, `host_batch`, `heartbeat`) | Pair 1 | Pair 4 (Ingestion), Pair 2 (Detection) | Agreed, schema to be added by Pair 1 |
| Ingestion acknowledgement | Pair 4 | Pair 1 | Open, depends on transport (point H) |
| Alert | Pair 2 | Pair 4 (Dashboard) | Open, Pair 2 and Pair 4 to agree |
