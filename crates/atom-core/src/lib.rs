//! Логика Atom, которая не зависит от окна и движка страниц.
//! Её можно собрать и прогнать тестами на любой системе.

pub mod bookmarks;
pub mod download;
pub mod favorites;
pub mod filters;
pub mod history;
pub mod ipc;
pub mod launch;
pub mod navigation;
pub mod omnibox;
pub mod permissions;
pub mod privacy;
pub mod session;
pub mod settings;
pub mod sleep;
pub mod store;
pub mod suggest;
pub mod update;
pub mod vault;
