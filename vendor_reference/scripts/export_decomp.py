# @category Analysis
# Export Ghidra's decompiler output for every internal function in the imported program.
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
import os

out_dir = getScriptArgs()[0]
if '(m)' in out_dir.lower():
    raise RuntimeError('Refusing output path containing (m)')
if not os.path.isdir(out_dir):
    os.makedirs(out_dir)
output_path = os.path.join(out_dir, 'functions.c')
if '(m)' in output_path.lower():
    raise RuntimeError('Refusing output path containing (m)')
monitor = ConsoleTaskMonitor()
decompiler = DecompInterface()
decompiler.openProgram(currentProgram)
listing = currentProgram.getListing()
functions = currentProgram.getFunctionManager().getFunctions(True)
count = 0
with open(output_path, 'w') as output:
    output.write('/* Ghidra decompiler output. Decompiled pseudocode, not original source.\n')
    output.write(' * Input: %s\n */\n' % currentProgram.getName())
    for function in functions:
        if monitor.isCancelled():
            break
        if function.isExternal():
            continue
        result = decompiler.decompileFunction(function, 45, monitor)
        output.write('\n/* Function %s at %s */\n' % (function.getName(), function.getEntryPoint()))
        if result and result.decompileCompleted():
            output.write(result.getDecompiledFunction().getC())
            output.write('\n')
        else:
            output.write('/* decompilation failed: %s */\n' % (result.getErrorMessage() if result else 'no result'))
        count += 1
        if count % 100 == 0:
            output.flush()
print('Exported %d functions to %s' % (count, output_path))
