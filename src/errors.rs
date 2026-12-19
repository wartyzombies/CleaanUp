use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitKind {
    #[allow(dead_code)] // Used by successful/partial flows in later milestones.
    Success,
    Usage,
    #[allow(dead_code)] // Used when scan produces a report with errors (M1+).
    Partial,
    Refused,
}

impl ExitKind {
    pub fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Usage => 2,
            Self::Partial => 3,
            Self::Refused => 4,
        }
    }

    pub fn exit_code(self) -> ExitCode {
        ExitCode::from(self.code())
    }
}

#[derive(Debug)]
pub struct AppError {
    pub kind: ExitKind,
    pub message: String,
}

impl AppError {
    pub fn usage(msg: impl Into<String>) -> Self {
        Self {
            kind: ExitKind::Usage,
            message: msg.into(),
        }
    }

    pub fn partial(msg: impl Into<String>) -> Self {
        Self {
            kind: ExitKind::Partial,
            message: msg.into(),
        }
    }

    pub fn refused(msg: impl Into<String>) -> Self {
        Self {
            kind: ExitKind::Refused,
            message: msg.into(),
        }
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AppError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_spec() {
        assert_eq!(ExitKind::Success.code(), 0);
        assert_eq!(ExitKind::Usage.code(), 2);
        assert_eq!(ExitKind::Partial.code(), 3);
        assert_eq!(ExitKind::Refused.code(), 4);
    }
}
