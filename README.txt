===================================================================
                  HOW TO RUN THE CPACE PROTOTYPE
===================================================================

1. PREREQUISITES & INSTALLATION
--------------------------------
The implementation requires Python 3 and the official 'cryptography' 
library.

To install the library, open your command prompt (CMD) and run:

   py/python -m pip install cryptography

Verify that the installation finished successfully before proceeding 
to the next steps.


2. EXECUTION STEPS
-------------------
 CMD1
py/python server.py

CMD2  
 py/python client.py

3. RUNNING THE AUTOMATED TESTS (הפעלת הבדיקות)
------------------------------------------------------------------------
To run the 4 automated cryptographic and edge-case test scenarios 
simultaneously, execute this command in any terminal window:

py/python -m unittest test_cpace.py

*(Note: On Mac/Linux, use 'python3 -m unittest test_cpace.py')*

EXPECTED OUTCOME:
The framework will run all tests internally and print "OK" at the end.
========================================================================