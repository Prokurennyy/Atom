//! Логика Atom, которая не зависит от окна и движка страниц.
//! Её можно собрать и прогнать тестами на любой системе.

pub mod bookmarks;
pub mod filters;
pub mod history;
pub mod download;
pub mod favorites;
pub mod ipc;
pub mod launch;
pub mod navigation;
pub mod omnibox;
pub mod privacy;
pub mod session;
pub mod sleep;
pub mod store;
pub mod suggest;
pub mod settings;
pub mod update;
