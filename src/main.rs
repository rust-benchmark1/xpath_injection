use actix_web::{App, HttpResponse, HttpServer, Responder, get, web};
use serde::Deserialize;
use std::fs;
use sxd_document::parser;
use sxd_xpath::{Context, Factory, Value};

// Struct to capture the username from query parameters.
// e.g., /vulnerable?username=alice
#[derive(Deserialize)]
struct UserQuery {
    username: String,
}

/// # Vulnerable Handler
/// This function demonstrates an XPath injection vulnerability.
/// It constructs an XPath query by directly concatenating user-provided input.
///
/// ## The Flaw
/// The query string is built like this: `format!("//user[username='{}']/role/text()", query.username)`
/// If a user provides a malicious string like `' or '1'='1`, the query becomes:
/// `//user[username='' or '1'='1']/role/text()`
/// This condition ` '1'='1' ` is always true, causing the query to select the roles of *all* users,
/// exposing data that should not be accessible.
#[get("/vulnerable")]
async fn vulnerable_user_lookup(query: web::Query<UserQuery>) -> impl Responder {
    let xml_content = match fs::read_to_string("users.xml") {
        Ok(content) => content,
        Err(_) => return HttpResponse::InternalServerError().body("Could not read users.xml"),
    };

    let package = match parser::parse(&xml_content) {
        Ok(p) => p,
        Err(_) => return HttpResponse::InternalServerError().body("Failed to parse XML."),
    };

    let document = package.as_document();
    let factory = Factory::new();

    // VULNERABLE: Directly embedding user input into the query string.
    let xpath_query = format!("//user[username='{}']/role/text()", query.username);
    println!("[Vulnerable] Executing XPath: {}", xpath_query);

    let xpath = match factory.build(&xpath_query) {
        Ok(Some(xpath)) => xpath,
        _ => return HttpResponse::BadRequest().body("Invalid XPath expression constructed."),
    };

    let context = Context::new();
    let result = match xpath.evaluate(&context, document.root()) {
        Ok(value) => value,
        Err(_) => return HttpResponse::InternalServerError().body("XPath evaluation failed."),
    };

    if let Value::Nodeset(nodeset) = result {
        let roles: Vec<String> = nodeset.iter().map(|node| node.string_value()).collect();
        HttpResponse::Ok().json(roles)
    } else {
        HttpResponse::Ok().json(Vec::<String>::new())
    }
}

/// # Secure Handler
/// This function demonstrates how to prevent XPath injection.
/// It uses a parameterized query and a context to safely handle user input.
///
/// ## The Mitigation
/// 1.  **Parameterized Query**: The XPath query uses a variable placeholder: `//user[username=$user]/role/text()`.
///     The `$user` is a variable, not raw text.
/// 2.  **Context Binding**: A `Context` object is created, and the user-provided username is bound to the `$user` variable.
///     The XPath engine handles the escaping and ensures the input is treated as a literal string value, not part of the query logic.
///
/// This way, even if a user sends `' or '1'='1`, the engine searches for a username that is literally the string `' or '1'='1'`,
/// which won't be found, thus preventing the injection.
#[get("/secure")]
async fn secure_user_lookup(query: web::Query<UserQuery>) -> impl Responder {
    let xml_content = match fs::read_to_string("users.xml") {
        Ok(content) => content,
        Err(_) => return HttpResponse::InternalServerError().body("Could not read users.xml"),
    };

    let package = match parser::parse(&xml_content) {
        Ok(p) => p,
        Err(_) => return HttpResponse::InternalServerError().body("Failed to parse XML."),
    };

    let document = package.as_document();
    let factory = Factory::new();

    // SECURE: Use a variable placeholder `$user` in the query.
    let xpath_query = "//user[username=$user]/role/text()";
    println!("[Secure] Executing XPath: {}", xpath_query);
    println!("[Secure] With variable $user = {}", query.username);

    let xpath = match factory.build(xpath_query) {
        Ok(Some(xpath)) => xpath,
        _ => return HttpResponse::BadRequest().body("Invalid XPath expression."),
    };

    // SECURE: Create a context and bind the user input as a variable.
    let mut context = Context::new();
    context.set_variable("user", Value::String(query.username.clone()));

    let result = match xpath.evaluate(&context, document.root()) {
        Ok(value) => value,
        Err(_) => return HttpResponse::InternalServerError().body("XPath evaluation failed."),
    };

    if let Value::Nodeset(nodeset) = result {
        let roles: Vec<String> = nodeset.iter().map(|node| node.string_value()).collect();
        HttpResponse::Ok().json(roles)
    } else {
        HttpResponse::Ok().json(Vec::<String>::new())
    }
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    println!("🚀 Server starting at http://127.0.0.1:8080");
    println!("Vulnerable endpoint: /vulnerable?username=<name>");
    println!("Secure endpoint:   /secure?username=<name>");

    HttpServer::new(|| {
        App::new()
            .service(vulnerable_user_lookup)
            .service(secure_user_lookup)
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await
}
