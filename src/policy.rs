use std::{collections::BTreeMap, ffi::CStr, fmt::Display};

use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use wasmi::{Config, Engine, Instance, Linker, Memory, MemoryType, Module, Store, Val};

use crate::{ClauseResult, Error, Result};

const POLICY_WASM: &[u8] = include_bytes!("../policy/contract.wasm");
const ENTRYPOINT: &str = "agentropy/contract/results";
const FUEL_LIMIT: u64 = 25_000_000;

#[derive(Serialize)]
struct Input<'a> {
    clauses: &'a [Value],
    sources: &'a Value,
}

pub(crate) fn evaluate(clauses: &[Value], sources: &Value) -> Result<Vec<ClauseResult>> {
    let mut config = Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, POLICY_WASM).map_err(runtime_error)?;
    let mut store = Store::new(&engine, ());
    store.set_fuel(FUEL_LIMIT).map_err(runtime_error)?;
    // A page is 64 KiB. The linear memory may grow to at most 32 MiB.
    let memory = Memory::new(&mut store, MemoryType::new(8, Some(512))).map_err(runtime_error)?;
    let mut linker = Linker::new(&engine);
    linker
        .define("env", "memory", memory)
        .map_err(runtime_error)?;
    link_imports(&mut linker).map_err(runtime_error)?;
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .map_err(runtime_error)?;

    let version = instance
        .get_global(&store, "opa_wasm_abi_version")
        .map(|global| global.get(&store));
    if !matches!(version, Some(Val::I32(1))) {
        return Err(runtime_error("unsupported OPA policy ABI"));
    }
    let builtins = instance
        .get_typed_func::<(), i32>(&store, "builtins")
        .map_err(runtime_error)?
        .call(&mut store, ())
        .map_err(runtime_error)?;
    let imports: BTreeMap<String, i32> = read_value(instance, memory, &mut store, builtins)?;
    if !imports.is_empty() {
        return Err(runtime_error("embedded policy requires external built-ins"));
    }
    let entrypoints = instance
        .get_typed_func::<(), i32>(&store, "entrypoints")
        .map_err(runtime_error)?
        .call(&mut store, ())
        .map_err(runtime_error)?;
    let entries: BTreeMap<String, i32> = read_value(instance, memory, &mut store, entrypoints)?;
    let entry = *entries
        .get(ENTRYPOINT)
        .ok_or_else(|| runtime_error("embedded policy entrypoint is missing"))?;
    let input = serde_json::to_vec(&Input { clauses, sources }).map_err(runtime_error)?;
    let output = run(instance, memory, &mut store, entry, &input)?;
    let [output]: [Evaluation; 1] = read_value(instance, memory, &mut store, output)?;
    if output.result.len() != clauses.len()
        || output.result.iter().zip(clauses).any(|(result, clause)| {
            Some(result.id.as_str()) != clause.get("id").and_then(Value::as_str)
        })
    {
        return Err(runtime_error(
            "policy did not return one result per condition",
        ));
    }
    Ok(output.result)
}

#[derive(serde::Deserialize)]
struct Evaluation {
    result: Vec<ClauseResult>,
}

fn run(
    instance: Instance,
    memory: Memory,
    store: &mut Store<()>,
    entry: i32,
    input: &[u8],
) -> Result<i32> {
    let size = i32::try_from(input.len()).map_err(runtime_error)?;
    let address = instance
        .get_typed_func::<i32, i32>(&*store, "opa_malloc")
        .map_err(runtime_error)?
        .call(&mut *store, size)
        .map_err(runtime_error)?;
    memory
        .write(
            &mut *store,
            usize::try_from(address).map_err(runtime_error)?,
            input,
        )
        .map_err(runtime_error)?;
    let value = instance
        .get_typed_func::<(i32, i32), i32>(&*store, "opa_json_parse")
        .map_err(runtime_error)?
        .call(&mut *store, (address, size))
        .map_err(runtime_error)?;
    if value == 0 {
        return Err(runtime_error("policy could not parse its input"));
    }
    let context = instance
        .get_typed_func::<(), i32>(&*store, "opa_eval_ctx_new")
        .map_err(runtime_error)?
        .call(&mut *store, ())
        .map_err(runtime_error)?;
    instance
        .get_typed_func::<(i32, i32), ()>(&*store, "opa_eval_ctx_set_input")
        .map_err(runtime_error)?
        .call(&mut *store, (context, value))
        .map_err(runtime_error)?;
    instance
        .get_typed_func::<(i32, i32), ()>(&*store, "opa_eval_ctx_set_entrypoint")
        .map_err(runtime_error)?
        .call(&mut *store, (context, entry))
        .map_err(runtime_error)?;
    instance
        .get_typed_func::<i32, i32>(&*store, "eval")
        .map_err(runtime_error)?
        .call(&mut *store, context)
        .map_err(runtime_error)?;
    instance
        .get_typed_func::<i32, i32>(&*store, "opa_eval_ctx_get_result")
        .map_err(runtime_error)?
        .call(&mut *store, context)
        .map_err(runtime_error)
}

fn read_value<T: DeserializeOwned>(
    instance: Instance,
    memory: Memory,
    store: &mut Store<()>,
    value: i32,
) -> Result<T> {
    let address = instance
        .get_typed_func::<i32, i32>(&*store, "opa_json_dump")
        .map_err(runtime_error)?
        .call(&mut *store, value)
        .map_err(runtime_error)?;
    let offset = usize::try_from(address).map_err(runtime_error)?;
    let data = memory
        .data(&*store)
        .get(offset..)
        .ok_or_else(|| runtime_error("policy result pointer is outside memory"))?;
    let json = CStr::from_bytes_until_nul(data).map_err(runtime_error)?;
    serde_json::from_slice(json.to_bytes()).map_err(runtime_error)
}

fn link_imports(linker: &mut Linker<()>) -> std::result::Result<(), wasmi::Error> {
    linker.func_wrap("env", "opa_abort", |_: i32| {
        Err::<(), _>(wasmi::Error::new("embedded policy aborted"))
    })?;
    linker.func_wrap("env", "opa_println", |_: i32| ())?;
    linker.func_wrap("env", "opa_builtin0", |_: i32, _: i32| external_builtin())?;
    linker.func_wrap("env", "opa_builtin1", |_: i32, _: i32, _: i32| {
        external_builtin()
    })?;
    linker.func_wrap("env", "opa_builtin2", |_: i32, _: i32, _: i32, _: i32| {
        external_builtin()
    })?;
    linker.func_wrap(
        "env",
        "opa_builtin3",
        |_: i32, _: i32, _: i32, _: i32, _: i32| external_builtin(),
    )?;
    linker.func_wrap(
        "env",
        "opa_builtin4",
        |_: i32, _: i32, _: i32, _: i32, _: i32, _: i32| external_builtin(),
    )?;
    Ok(())
}

fn external_builtin() -> std::result::Result<i32, wasmi::Error> {
    Err(wasmi::Error::new("external policy built-ins are disabled"))
}

fn runtime_error(cause: impl Display) -> Error {
    Error::new("POLICY_RUNTIME", cause.to_string())
}
