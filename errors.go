package imap

import (
	"errors"
	"fmt"
)

// Sentinel errors returned by the imap package. Callers should inspect errors
// with [errors.Is] and [errors.As].
var (
	// ErrMailboxChanged means the fetched identity no longer matches the selected mailbox.
	ErrMailboxChanged = errors.New("imap: mailbox changed")

	// ErrConnectionFailed indicates that opening, upgrading, or maintaining the IMAP connection failed
	// (PHP equivalent: ConnectionFailedException).
	ErrConnectionFailed = errors.New("imap: connection failed")

	// ErrAuthFailed indicates that IMAP LOGIN or AUTHENTICATE failed
	// (PHP equivalent: AuthFailedException).
	ErrAuthFailed = errors.New("imap: authentication failed")

	// ErrBadRequest indicates an unexpected or malformed tagged response status
	// (PHP equivalent: ImapBadRequestException).
	ErrBadRequest = errors.New("imap: bad request")

	// ErrServerError indicates that the IMAP server returned NO, BAD, or BYE
	// (PHP equivalent: ImapServerErrorException).
	ErrServerError = errors.New("imap: server error")

	// ErrResponse indicates that an IMAP response failed validation
	// (PHP equivalent: ResponseException).
	ErrResponse = errors.New("imap: invalid response")

	// ErrNotSupportedCapability indicates that the server lacks a required IMAP capability such as IDLE
	// (PHP equivalent: NotSupportedCapabilityException).
	ErrNotSupportedCapability = errors.New("imap: capability not supported")

	// ErrProtocolNotSupported indicates an unsupported account protocol
	// (PHP equivalent: ProtocolNotSupportedException).
	ErrProtocolNotSupported = errors.New("imap: protocol not supported")

	// ErrFolderFetching indicates that listing or resolving a folder failed
	// (PHP equivalent: FolderFetchingException).
	ErrFolderFetching = errors.New("imap: folder fetching failed")

	// ErrFolderNotFound indicates that a requested folder does not exist.
	ErrFolderNotFound = errors.New("imap: folder not found")

	// ErrMessageNotFound indicates that a requested message UID or sequence number was not found
	// (PHP equivalent: MessageNotFoundException).
	ErrMessageNotFound = errors.New("imap: message not found")

	// ErrMessageHeaderFetching indicates that message headers could not be fetched
	// (PHP equivalent: MessageHeaderFetchingException).
	ErrMessageHeaderFetching = errors.New("imap: message header fetching failed")

	// ErrMessageContentFetching indicates that message content or MIME structure could not be fetched or parsed
	// (PHP equivalent: MessageContentFetchingException).
	ErrMessageContentFetching = errors.New("imap: message content fetching failed")

	// ErrMessageFlag indicates that reading or updating message flags failed
	// (PHP equivalent: MessageFlagException).
	ErrMessageFlag = errors.New("imap: message flag operation failed")

	// ErrMessageSizeFetching indicates that a message's RFC822.SIZE could not be fetched
	// (PHP equivalent: MessageSizeFetchingException).
	ErrMessageSizeFetching = errors.New("imap: message size fetching failed")

	// ErrGetMessagesFailed indicates that executing a search or curating query results failed
	// (PHP equivalent: GetMessagesFailedException).
	ErrGetMessagesFailed = errors.New("imap: get messages failed")

	// ErrInvalidMessageDate indicates that a message Date header could not be parsed and no fallback date is set
	// (PHP equivalent: InvalidMessageDateException).
	ErrInvalidMessageDate = errors.New("imap: invalid message date")

	// ErrInvalidSearchCriteria indicates an invalid or disallowed IMAP search criterion
	// (PHP equivalent: InvalidWhereQueryCriteriaException).
	ErrInvalidSearchCriteria = errors.New("imap: invalid search criteria")

	// ErrMessageSearchValidation indicates an invalid search parameter such as an unparseable date
	// (PHP equivalent: MessageSearchValidationException).
	ErrMessageSearchValidation = errors.New("imap: search validation failed")

	// ErrSpoofingDetected indicates that sender headers conflict and DetectSpoofingError is enabled
	// (PHP equivalent: SpoofingAttemptDetectedException).
	ErrSpoofingDetected = errors.New("imap: spoofing attempt detected")

	// ErrInvalidConfig indicates an invalid or inconsistent client/account configuration.
	ErrInvalidConfig = errors.New("imap: invalid configuration")

	// ErrCommandInjection indicates an argument containing disallowed control bytes or IMAP injection characters.
	ErrCommandInjection = errors.New("imap: disallowed control or injection character in command argument")

	// ErrPlaintextLoginDisallowed indicates an attempted LOGIN or AUTHENTICATE over an unencrypted connection
	// without SecurityOptions.UnsafeAllowPlaintextLogin enabled.
	ErrPlaintextLoginDisallowed = errors.New("imap: plaintext authentication refused over unencrypted connection")

	// ErrInsecureTLSRequired indicates that TLSConfig.InsecureSkipVerify was set without
	// explicitly setting SecurityOptions.UnsafeDisableTLSVerification.
	ErrInsecureTLSRequired = errors.New("imap: TLSConfig.InsecureSkipVerify requires Security.UnsafeDisableTLSVerification")

	// ErrLineLimitExceeded indicates that a server response line exceeded Limits.MaxResponseLineBytes.
	ErrLineLimitExceeded = errors.New("imap: response line exceeds maximum allowed size")

	// ErrLiteralLimitExceeded indicates that a server literal exceeded Limits.MaxLiteralBytes.
	ErrLiteralLimitExceeded = errors.New("imap: literal exceeds maximum allowed size")

	// ErrResponseLimitExceeded indicates that a command response exceeded the response budget.
	ErrResponseLimitExceeded = errors.New("imap: response exceeds configured budget")

	// ErrMessageLimitExceeded indicates that a raw message exceeded Limits.MaxMessageBytes.
	ErrMessageLimitExceeded = errors.New("imap: message exceeds maximum allowed size")

	// ErrAttachmentLimitExceeded indicates that an attachment or total attachments exceeded configured limits.
	ErrAttachmentLimitExceeded = errors.New("imap: attachment exceeds maximum allowed size")

	// ErrBodyStructureDepthExceeded indicates that a BODYSTRUCTURE or parenthesized list exceeded depth or node limits.
	ErrBodyStructureDepthExceeded = errors.New("imap: BODYSTRUCTURE exceeds maximum nesting depth or node limit")

	// ErrInvalidFilename indicates an empty or unsafe attachment filename.
	ErrInvalidFilename = errors.New("imap: invalid attachment filename")

	// ErrPathTraversal indicates an attachment path or filename attempting directory traversal.
	ErrPathTraversal = errors.New("imap: path traversal detected in attachment filename")

	// ErrIdleTimeout indicates that an IDLE session reached its configured timeout.
	ErrIdleTimeout = errors.New("imap: IDLE timeout reached")

	// ErrClosed indicates an operation on a closed or disconnected client/protocol.
	ErrClosed = errors.New("imap: connection closed")
)

// ServerError describes a non-OK tagged IMAP completion status (NO, BAD, or BYE).
type ServerError struct {
	// Command is the IMAP command that failed (for example "SELECT" or "SEARCH").
	Command string
	// Status is the IMAP response condition ("NO", "BAD", or "BYE").
	Status string
	// Code is the optional bracketed response code (for example "NONEXISTENT" or "AUTHENTICATIONFAILED").
	Code string
	// Message is the server's human-readable response text.
	Message string
}

// Error formats the server error without including any credentials.
func (e *ServerError) Error() string {
	if e == nil {
		return ErrServerError.Error()
	}
	if e.Code != "" {
		return fmt.Sprintf("imap: %s failed with %s [%s]: %s", e.Command, e.Status, e.Code, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("imap: %s failed with %s: %s", e.Command, e.Status, e.Message)
	}
	return fmt.Sprintf("imap: %s failed with %s", e.Command, e.Status)
}

// Unwrap returns ErrServerError (or ErrBadRequest for unknown status codes) for errors.Is matching.
func (e *ServerError) Unwrap() error {
	if e == nil {
		return ErrServerError
	}
	switch e.Status {
	case "NO", "BAD", "BYE":
		return ErrServerError
	default:
		return ErrBadRequest
	}
}
