prog = currentProgram
lang = prog.getLanguage()
print("ALIGNMENT = %d" % lang.getInstructionAlignment())
print("minInstrLen = %s" % lang.getInstructionMinLength())
print("maxInstrLen = %s" % lang.getInstructionMaxLength())