# Scan progress events

cdxgen describes what a run is doing with a small set of events. The terminal display, `--log-format json` and programs that import cdxgen all read the same events.

## Reading the events

A program that calls `createBom` can pass an `onProgress` function in its options. It is called synchronously with each event while the BOM is built.

```js
import { createBom } from "@cdxgen/cdxgen";

await createBom("./project", {
  onProgress(event) {
    if (event.type === "step.finished") {
      console.log(event.name, event.outcome, event.components);
    }
  },
});
```

An error thrown by the function, or a rejected promise it returns, is ignored and never fails the scan. Events are published for the whole process, so a program that runs several scans at once receives the events of all of them.

Events never hold file contents. Strings are bounded in length, lose control characters, and have URL credentials, URL query strings and known token shapes removed. Paths and project names come from the scanned project, so treat them as untrusted text.

## Events

Every event has a `type` and `ts`, the time it was published as an ISO 8601 string. A field with no value is left out.

| Type            | Fields                                                                | Meaning                                                      |
| --------------- | --------------------------------------------------------------------- | ------------------------------------------------------------ |
| `scan.planned`  | `title`, `total`, `steps` (a list of `{ id, name }`)                  | The steps that apply are known                               |
| `step.started`  | `id`, `name`, `subject`, `tool`                                       | A step, normally one ecosystem, began                        |
| `step.updated`  | `id`, `detail`, `tool`, `done`, `total`, `unit`                       | Something changed in a running step                          |
| `step.finished` | `id`, `name`, `outcome`, `components`, `elapsedMs`, `reason`          | A step ended                                                 |
| `scan.updated`  | `done`, `total`                                                       | Paths scanned, in a scan of many paths such as an image      |
| `note`          | `kind`, `code`, `severity`, `ecosystem`, `subject`, `message`, `action`       | Something the reader should know                             |
| `bom.written`   | `path`, `format`, `specVersion`, `components`, `outcome`, `elapsedMs` | A BOM was written; without `path` it went to standard output |

The `outcome` of a step is `ok`, `empty` (it ran and found nothing), `failed` or `skipped`. The `outcome` of a BOM is `ok`, `partial`, `failed` or `empty`. The `severity` of a note is `info`, `warning`, `error` or `security`. `elapsedMs` is in milliseconds. `tool` names a build tool and at most its subcommand, for example `gradle dependencies`.

A scan of many paths publishes `step.started` and `step.finished` once for each path, with the same `id`. Add up `components` and `elapsedMs` by `id`, and treat the step as failed if any path failed.

A `note` event is published every time a note is recorded, including the repeats that the terminal folds into one line. `kind` is a stable identifier to group by; `code` is present when the message is in the catalogue of messages; `message` is written for people and may be reworded.

## JSON log records

With `--log-format json` (or `CDXGEN_LOG_FORMAT=json`) nothing is drawn, and each event is written to the diagnostic stream as one line of JSON. A record has `ts`, `level` (`info`, `warn` or `error`), `msg` (a short sentence for people), `event` (the event type) and the fields of the event.

```json
{"ts":"2027-01-01T12:00:00.000Z","level":"warn","msg":"Finished Go: failed, 2 components in 1.5s","event":"step.finished","id":"golang","name":"Go","outcome":"failed","components":2,"elapsedMs":1500}
```

Other messages are written as records with only `ts`, `level` and `msg`. With `--quiet`, only error notes are written as event records.

## Compatibility

A minor release may add event types, add fields to an event or record, add values to `kind`, and reword `msg`, `message`, `action` and `reason`. It does not remove an event type or field, or change what one means. Readers should ignore types and fields they do not know.

## The closing record

With `--log-format json` every command that ends in a summary writes one last record with the event `run.summary`. It holds the `command`, the `outcome` (`ok`, `partial`, `failed` or `empty`), the `headline`, `total`, `unit`, `ecosystems`, `elapsedMs`, the `figures` as pairs of `label` and `value`, the `notes` grouped by kind with their `count` and `subjects`, the `outputs`, and the suggested `next` command. It is a record of the log only and is not passed to `onProgress`.
