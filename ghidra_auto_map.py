#@category WVS2
# Ghidra Jython script: locate string data and report code XREFs.
from ghidra.program.model.data import StringDataInstance
from ghidra.program.model.symbol import RefType

KEYWORDS = ("Peashooter", "Sun")
listing = currentProgram.getListing()
refs = currentProgram.getReferenceManager()
fm = currentProgram.getFunctionManager()
monitor.setMessage("Searching strings and resolving XREFs")

def string_value(data):
    try:
        if data is None or not data.hasValue():
            return None
        value = data.getValue()
        if value is None:
            return None
        return str(value)
    except Exception:
        return None

for data in listing.getDefinedData(True):
    monitor.checkCancelled()
    text = string_value(data)
    if text is None or not any(word.lower() in text.lower() for word in KEYWORDS):
        continue
    print("STRING {}: {}".format(data.getAddress(), text))
    for ref in refs.getReferencesTo(data.getAddress()):
        source = ref.getFromAddress()
        if not ref.getReferenceType().isFlow():
            fn = fm.getFunctionContaining(source)
            if fn is not None:
                print("  XREF {} -> {} {}".format(source, fn.getEntryPoint(), fn.getName()))
            else:
                print("  XREF {} (no containing function)".format(source))
# Provide bounded candidates for downstream analyzers when keyword XREFs are absent.
for index, fn in enumerate(fm.getFunctions(True)):
    monitor.checkCancelled()
    if index >= 128:
        break
    print("FUNCTION_CANDIDATE {} {}".format(fn.getEntryPoint(), fn.getName()))
print("Finished string XREF scan")
