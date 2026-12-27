import { DavError } from '../webdav/content.mjs'

export class S3Error extends DavError {
  constructor(status, code, message) {
    super(status, message)
    this.s3Code = code
  }
}

const CODES = {
  400: 'InvalidRequest', 403: 'AccessDenied', 404: 'NoSuchKey', 409: 'OperationAborted', 411: 'MissingContentLength',
  412: 'PreconditionFailed', 413: 'EntityTooLarge', 416: 'InvalidRange', 501: 'NotImplemented', 503: 'SlowDown',
}

/** Status, S3 error code and text for any error of the vault or this server. */
export function describe(error) {
  if (!(error instanceof DavError)) return { status: 500, code: 'InternalError', message: 'Something went wrong in sf serve s3.' }
  // Clients repeat every 5xx. A full vault does not empty itself.
  if (error.davStatus === 507) return { status: 403, code: 'QuotaExceeded', message: error.reason ?? 'Your ShieldFive storage is full.' }
  if (error.code === 'key_refused') return { status: 403, code: 'InvalidAccessKeyId', message: error.reason }
  const status = error.davStatus === 502 ? 503 : error.davStatus
  return { status, code: error.s3Code ?? CODES[status] ?? 'InternalError', message: error.reason ?? 'The request could not be completed.' }
}
