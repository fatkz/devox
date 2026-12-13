import { importH1ConvertedBatch, type H1ConvertedImportInput, type H1ConvertedImportResult } from "./h1-markdown";

/** The converted archive is shared; source descriptors remain distinct per record. */
export { H1ConvertedStore as H1TextStore } from "./h1-markdown";
export type { H1ConvertedRecord as H1TextRecord, H1MarkdownOptions as H1TextOptions, H1MarkdownReadInput as H1TextReadInput, H1MarkdownSearchInput as H1TextSearchInput } from "./h1-markdown";
export type H1TextImportInput = H1ConvertedImportInput;
export type H1TextImportResult = H1ConvertedImportResult;

/** Accept only the pinned aldaor/HackerOneReports source format, with no source HTTP. */
export function importH1TextBatch(input: H1TextImportInput): H1TextImportResult { return importH1ConvertedBatch(input, "text"); }
