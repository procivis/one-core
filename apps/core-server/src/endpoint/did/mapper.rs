use one_core::model::did::SortableDidColumn;

use super::dto::SortableDidColumnRestDTO;

impl From<SortableDidColumnRestDTO> for SortableDidColumn {
    fn from(value: SortableDidColumnRestDTO) -> Self {
        match value {
            SortableDidColumnRestDTO::Name => Self::Name,
            SortableDidColumnRestDTO::CreatedDate => Self::CreatedDate,
            SortableDidColumnRestDTO::Method => Self::Method,
            SortableDidColumnRestDTO::Type => Self::IsRemote,
            SortableDidColumnRestDTO::Did => Self::Did,
            SortableDidColumnRestDTO::Deactivated => Self::Deactivated,
        }
    }
}
