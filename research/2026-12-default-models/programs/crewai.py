from crewai import Agent, Crew, Task

agent = Agent(role="writer", goal="write", backstory="none")
task = Task(description="say hi", expected_output="hi", agent=agent)
print(Crew(agents=[agent], tasks=[task]).kickoff())
