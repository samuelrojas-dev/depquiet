from agents import Agent, Runner

print(Runner.run_sync(Agent(name="Assistant"), "hi").final_output)
