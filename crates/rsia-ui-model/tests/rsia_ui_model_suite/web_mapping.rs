//! Fixture-only Web mapping: both surfaces consume one `UiPage` in one order.

use crate::support;

use rsia_ui_model::{UiNodeId, UiPage};
use support::fixture_page;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
enum Column {
    Left,
    Center,
    Right,
}

struct WebNode {
    column: Column,
    id: UiNodeId,
}

fn web_nodes(page: &UiPage) -> Vec<WebNode> {
    page.nodes
        .iter()
        .map(|node| WebNode {
            column: Column::Center,
            id: node.id.clone(),
        })
        .collect()
}

#[test]
fn tui_and_web_consume_the_same_page_in_the_same_order() {
    let page = fixture_page();
    let web = web_nodes(&page);
    let tui = page.nodes.iter().map(|n| n.id.clone()).collect::<Vec<_>>();
    assert_eq!(
        web.iter().map(|n| n.id.clone()).collect::<Vec<_>>(),
        tui,
        "the Web mapping must not reorder or drop page nodes"
    );
    assert_eq!(
        web.iter().filter(|n| n.column == Column::Center).count(),
        page.nodes.len()
    );
}
